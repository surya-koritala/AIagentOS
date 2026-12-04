//! Vision support — send images to vision-capable LLMs.

use crate::connector::{ImagePart, StandardMessage};

/// Encode an image file as a base64 data URL for vision models.
pub fn image_to_data_url(path: &str) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Can't read image: {}", e))?;
    let mime = if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".jpg") || path.ends_with(".jpeg") {
        "image/jpeg"
    } else if path.ends_with(".gif") {
        "image/gif"
    } else if path.ends_with(".webp") {
        "image/webp"
    } else {
        "image/png"
    };
    let b64 = base64_encode(&bytes);
    Ok(format!("data:{};base64,{}", mime, b64))
}

/// Create a vision message with text + image.
pub fn vision_message(text: &str, image_path: &str) -> Result<serde_json::Value, String> {
    let data_url = image_to_data_url(image_path)?;
    Ok(serde_json::json!({
        "role": "user",
        "content": [
            {"type": "text", "text": text},
            {"type": "image_url", "image_url": {"url": data_url}}
        ]
    }))
}

/// Create a vision message from raw bytes.
pub fn vision_message_from_bytes(text: &str, bytes: &[u8], mime: &str) -> serde_json::Value {
    let b64 = base64_encode(bytes);
    serde_json::json!({
        "role": "user",
        "content": [
            {"type": "text", "text": text},
            {"type": "image_url", "image_url": {"url": format!("data:{};base64,{}", mime, b64)}}
        ]
    })
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        output.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        output.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

/// Most images sent with one request. Older images are replaced by a note.
pub const MAX_IMAGES_PER_REQUEST: usize = 4;
/// Largest image the store accepts and the connector sends.
pub const MAX_IMAGE_BYTES: usize = 5 * 1024 * 1024;
/// Media types an attachment may have.
pub const IMAGE_MEDIA_TYPES: &[&str] = &["image/png", "image/jpeg", "image/webp", "image/gif"];

/// Owner and digest of a stored image.
type BlobKey = (crate::AgentId, String);
/// Media type and bytes of a stored image.
type Blob = (String, std::sync::Arc<Vec<u8>>);

/// Digest-addressed image blobs, kept per agent.
///
/// A message carries `sha256:<hex>` references ([`ImagePart::data_ref`]);
/// the bytes live here — under `<data dir>/attachments/<agent>/<hex>` when
/// the kernel has a data directory, and in memory otherwise — so a persisted
/// conversation stores a reference, not megabytes of base64. A blob belongs
/// to the agent that produced it: [`owns`](Self::owns) is what lets the
/// executor attach a reference a tool result names, and refuses a reference
/// to another agent's image.
///
/// Images are stored as captured. They are not downscaled: the workspace
/// lock file has no image-resampling crate, so the bound is on bytes
/// ([`MAX_IMAGE_BYTES`]) and count ([`MAX_IMAGES_PER_REQUEST`]).
pub struct AttachmentStore {
    root: Option<std::path::PathBuf>,
    memory: dashmap::DashMap<BlobKey, Blob>,
    media_types: dashmap::DashMap<String, String>,
}

impl AttachmentStore {
    /// A store that keeps blobs in memory only.
    pub fn in_memory() -> Self {
        Self {
            root: None,
            memory: dashmap::DashMap::new(),
            media_types: dashmap::DashMap::new(),
        }
    }

    /// A store that persists blobs under `root`.
    pub fn at(root: impl Into<std::path::PathBuf>) -> Self {
        Self {
            root: Some(root.into()),
            memory: dashmap::DashMap::new(),
            media_types: dashmap::DashMap::new(),
        }
    }

    fn hex(data_ref: &str) -> Option<&str> {
        let hex = data_ref.strip_prefix("sha256:")?;
        (hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(hex)
    }

    fn path(&self, agent: crate::AgentId, hex: &str) -> Option<std::path::PathBuf> {
        Some(self.root.as_ref()?.join(agent.to_string()).join(hex))
    }

    /// Store `bytes` for `agent` and return the reference to attach.
    pub fn put(
        &self,
        agent: crate::AgentId,
        media_type: &str,
        bytes: &[u8],
    ) -> Result<ImagePart, String> {
        if !IMAGE_MEDIA_TYPES.contains(&media_type) {
            return Err("unsupported image media type".into());
        }
        if bytes.is_empty() || bytes.len() > MAX_IMAGE_BYTES {
            return Err(format!(
                "image is empty or larger than {} MiB",
                MAX_IMAGE_BYTES / (1024 * 1024)
            ));
        }
        let data_ref = crate::resources::opaque_identity(bytes);
        let hex = Self::hex(&data_ref).ok_or_else(|| "image digest is invalid".to_string())?;
        match self.path(agent, hex) {
            Some(path) => {
                let directory = path
                    .parent()
                    .ok_or_else(|| "attachment path is invalid".to_string())?;
                std::fs::create_dir_all(directory)
                    .and_then(|()| std::fs::write(&path, bytes))
                    .map_err(|_| "the image could not be stored".to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
                let _ = std::fs::write(path.with_extension("type"), media_type);
            }
            None => {
                self.memory.insert(
                    (agent, hex.to_string()),
                    (media_type.to_string(), std::sync::Arc::new(bytes.to_vec())),
                );
            }
        }
        self.media_types
            .insert(hex.to_string(), media_type.to_string());
        Ok(ImagePart::reference(media_type, data_ref))
    }

    /// Whether `agent` owns the blob `data_ref` names.
    pub fn owns(&self, agent: crate::AgentId, data_ref: &str) -> bool {
        let Some(hex) = Self::hex(data_ref) else {
            return false;
        };
        self.memory.contains_key(&(agent, hex.to_string()))
            || self.path(agent, hex).is_some_and(|path| path.is_file())
    }

    /// The bytes `data_ref` names, whichever agent stored them. Only the
    /// connector calls this, for references the executor already attached.
    pub fn resolve(&self, data_ref: &str) -> Option<Vec<u8>> {
        let hex = Self::hex(data_ref)?;
        if let Some(entry) = self.memory.iter().find(|entry| entry.key().1 == hex) {
            return Some(entry.value().1.as_ref().clone());
        }
        let root = self.root.as_ref()?;
        std::fs::read_dir(root).ok()?.flatten().find_map(|agent| {
            let bytes = std::fs::read(agent.path().join(hex)).ok()?;
            // The name is the digest; a file that no longer matches it is
            // not the image that was attached.
            (crate::resources::opaque_identity(&bytes) == data_ref
                && bytes.len() <= MAX_IMAGE_BYTES)
                .then_some(bytes)
        })
    }

    /// Remove every blob `agent` stored.
    pub fn remove_agent(&self, agent: crate::AgentId) {
        self.memory.retain(|key, _| key.0 != agent);
        if let Some(root) = &self.root {
            let _ = std::fs::remove_dir_all(root.join(agent.to_string()));
        }
    }
}

/// Make the attachments of `messages` ready for one request.
///
/// For a model that accepts images, the newest [`MAX_IMAGES_PER_REQUEST`]
/// attachments get their bytes from `store`; everything else — older images,
/// missing or oversized blobs, and every image when the model has no vision
/// — is removed and named in a text note appended to the message, so the
/// model knows an image existed and was not shown.
pub fn prepare_attachments(
    messages: &mut [StandardMessage],
    vision: bool,
    store: Option<&AttachmentStore>,
) {
    let total: usize = messages
        .iter()
        .map(|message| message.attachments.len())
        .sum();
    let mut index = 0_usize;
    for message in messages.iter_mut() {
        let mut kept = Vec::new();
        let mut notes = Vec::new();
        for mut part in std::mem::take(&mut message.attachments) {
            let recent = total - index <= MAX_IMAGES_PER_REQUEST;
            index += 1;
            if !vision {
                notes.push(format!(
                    "[image {} omitted: the model does not accept images]",
                    part.data_ref
                ));
                continue;
            }
            if !recent {
                notes.push(format!(
                    "[image {} omitted: only the latest {MAX_IMAGES_PER_REQUEST} images are sent]",
                    part.data_ref
                ));
                continue;
            }
            let bytes = IMAGE_MEDIA_TYPES
                .contains(&part.media_type.as_str())
                .then(|| store.and_then(|store| store.resolve(&part.data_ref)))
                .flatten();
            match bytes {
                Some(bytes) => {
                    part.data = Some(base64_encode(&bytes).into());
                    kept.push(part);
                }
                None => notes.push(format!(
                    "[image {} omitted: it is no longer available]",
                    part.data_ref
                )),
            }
        }
        message.attachments = kept;
        for note in notes {
            if !message.content.is_empty() {
                message.content.push('\n');
            }
            message.content.push_str(&note);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> crate::AgentId {
        uuid::Uuid::new_v4()
    }

    #[test]
    fn blobs_are_digest_addressed_and_owned_by_their_agent() {
        for store in [
            AttachmentStore::in_memory(),
            AttachmentStore::at(
                std::env::temp_dir().join(format!("starlings-attach-{}", uuid::Uuid::new_v4())),
            ),
        ] {
            let (owner, other) = (agent(), agent());
            let part = store.put(owner, "image/png", b"png-bytes").unwrap();
            assert!(part.data_ref.starts_with("sha256:"));
            assert!(part.data.is_none());
            assert!(store.owns(owner, &part.data_ref));
            assert!(!store.owns(other, &part.data_ref));
            assert_eq!(store.resolve(&part.data_ref).unwrap(), b"png-bytes");
            assert!(store.resolve("sha256:../../etc/passwd").is_none());
            assert!(store.put(owner, "text/html", b"x").is_err());
            assert!(store.put(owner, "image/png", b"").is_err());
            store.remove_agent(owner);
            assert!(!store.owns(owner, &part.data_ref));
            if let Some(root) = &store.root {
                let _ = std::fs::remove_dir_all(root);
            }
        }
    }

    #[test]
    fn a_serialised_message_holds_the_reference_not_the_bytes() {
        let store = AttachmentStore::in_memory();
        let part = store.put(agent(), "image/png", &[7_u8; 4096]).unwrap();
        let mut messages = vec![StandardMessage::tool_result("call-1", "{}")];
        messages[0].attachments.push(part.clone());
        prepare_attachments(&mut messages, true, Some(&store));
        assert!(messages[0].attachments[0].data.is_some());
        let stored = serde_json::to_string(&messages[0]).unwrap();
        assert!(stored.contains(&part.data_ref));
        assert!(stored.len() < 400, "{stored}");
        let restored: StandardMessage = serde_json::from_str(&stored).unwrap();
        assert_eq!(restored.attachments, vec![part]);
        // A message without attachments serialises exactly as before.
        let plain = serde_json::to_string(&StandardMessage::user("hi")).unwrap();
        assert!(!plain.contains("attachments"));
    }

    #[test]
    fn images_become_notes_without_vision_and_are_bounded_with_it() {
        let store = AttachmentStore::in_memory();
        let owner = agent();
        let mut messages: Vec<StandardMessage> = (0..6_u8)
            .map(|index| {
                let mut message = StandardMessage::tool_result(format!("c{index}"), "result");
                message
                    .attachments
                    .push(store.put(owner, "image/png", &[index + 1; 16]).unwrap());
                message
            })
            .collect();
        let mut blind = messages.clone();
        prepare_attachments(&mut blind, false, Some(&store));
        assert!(blind.iter().all(|message| message.attachments.is_empty()
            && message.content.contains("the model does not accept images")));

        prepare_attachments(&mut messages, true, Some(&store));
        let sent: usize = messages.iter().map(|m| m.attachments.len()).sum();
        assert_eq!(sent, MAX_IMAGES_PER_REQUEST);
        assert!(messages[0].content.contains("only the latest"));
        assert!(messages[5].attachments[0].data.is_some());

        // A reference to a blob that is gone is a note, not an error.
        let mut missing = vec![StandardMessage::user("look")];
        missing[0].attachments.push(ImagePart::reference(
            "image/png",
            format!("sha256:{}", "0".repeat(64)),
        ));
        prepare_attachments(&mut missing, true, Some(&store));
        assert!(missing[0].attachments.is_empty());
        assert!(missing[0].content.contains("no longer available"));
    }

    #[test]
    fn base64_encode_works() {
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64_encode(b"ab"), "YWI=");
    }

    #[test]
    fn image_data_url_format() {
        // Create a tiny test PNG
        let path = std::env::temp_dir().join(format!("test_vision_{}.png", uuid::Uuid::new_v4()));
        let path_text = path.to_string_lossy().into_owned();
        std::fs::write(&path, [0x89, 0x50, 0x4E, 0x47]).unwrap(); // PNG magic bytes
        let url = image_to_data_url(&path_text).unwrap();
        assert!(url.starts_with("data:image/png;base64,"));
        std::fs::remove_file(&path).ok();
    }
}
