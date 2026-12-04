//! The X11 parts of the Linux backend: screenshots, window activation and
//! the key-code lookup for key chords. AT-SPI has no call for any of them.
//!
//! All of this needs an X server. In a Wayland session without XWayland the
//! functions fail with a message that says so; with XWayland they see only
//! X11 clients (a screenshot of a native Wayland window is black).

use kernel::desktop::Rect;
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{
    AtomEnum, ClientMessageEvent, ConfigureWindowAux, ConnectionExt, EventMask, ImageFormat,
    InputFocus, StackMode, Window,
};
use x11rb::rust_connection::RustConnection;

/// Largest screenshot edge, in pixels.
const MAX_EDGE: u32 = 4096;

fn connect() -> Result<(RustConnection, usize), String> {
    if std::env::var_os("DISPLAY").is_none() {
        return Err(if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            "this needs an X11 display; the session is Wayland without XWayland, where it requires the desktop portal, which is not implemented".to_string()
        } else {
            "this needs an X11 display and DISPLAY is not set".to_string()
        });
    }
    x11rb::connect(None).map_err(|_| "the X11 display could not be opened".to_string())
}

/// PNG of a screen rectangle.
pub(super) fn capture(area: Rect) -> Result<Vec<u8>, String> {
    let (connection, screen_index) = connect()?;
    let setup = connection.setup();
    let screen = setup
        .roots
        .get(screen_index)
        .ok_or_else(|| "the X11 display has no screen".to_string())?;
    // Clip to the screen: GetImage fails for anything outside it.
    let left = area.x.max(0);
    let top = area.y.max(0);
    let right = (i64::from(area.x) + i64::from(area.w)).min(i64::from(screen.width_in_pixels));
    let bottom = (i64::from(area.y) + i64::from(area.h)).min(i64::from(screen.height_in_pixels));
    let width = u32::try_from(right - i64::from(left))
        .unwrap_or(0)
        .min(MAX_EDGE);
    let height = u32::try_from(bottom - i64::from(top))
        .unwrap_or(0)
        .min(MAX_EDGE);
    if width == 0 || height == 0 {
        return Err("the window is not on the screen".into());
    }
    let bits_per_pixel = setup
        .pixmap_formats
        .iter()
        .find(|format| format.depth == screen.root_depth)
        .map(|format| format.bits_per_pixel);
    if bits_per_pixel != Some(32)
        || setup.image_byte_order != x11rb::protocol::xproto::ImageOrder::LSB_FIRST
    {
        return Err("the X11 display uses a pixel format screenshots do not support".into());
    }
    let coordinate = |value: i32| i16::try_from(value).map_err(|_| "coordinate out of range");
    let size = |value: u32| u16::try_from(value).map_err(|_| "size out of range");
    let image = connection
        .get_image(
            ImageFormat::Z_PIXMAP,
            screen.root,
            coordinate(left)?,
            coordinate(top)?,
            size(width)?,
            size(height)?,
            u32::MAX,
        )
        .map_err(|_| "the screenshot request could not be sent".to_string())?
        .reply()
        .map_err(|_| "the X server refused the screenshot".to_string())?;
    let pixels = usize::try_from(u64::from(width) * u64::from(height))
        .map_err(|_| "screenshot too large".to_string())?;
    if image.data.len() < pixels * 4 {
        return Err("the X server returned a short image".into());
    }
    let mut rgb = Vec::with_capacity(pixels * 3);
    for pixel in image.data.chunks_exact(4).take(pixels) {
        // Little-endian xRGB: blue, green, red, padding.
        rgb.extend_from_slice(&[pixel[2], pixel[1], pixel[0]]);
    }
    let mut encoded = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut encoded, width, height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|_| "the screenshot could not be encoded".to_string())?;
        writer
            .write_image_data(&rgb)
            .map_err(|_| "the screenshot could not be encoded".to_string())?;
    }
    Ok(encoded)
}

fn atom(connection: &RustConnection, name: &str) -> Result<u32, String> {
    Ok(connection
        .intern_atom(false, name.as_bytes())
        .map_err(|_| "X11 request failed".to_string())?
        .reply()
        .map_err(|_| "X11 request failed".to_string())?
        .atom)
}

fn property(
    connection: &RustConnection,
    window: Window,
    property: u32,
) -> Option<x11rb::protocol::xproto::GetPropertyReply> {
    connection
        .get_property(false, window, property, AtomEnum::ANY, 0, 4096)
        .ok()?
        .reply()
        .ok()
}

fn candidates(connection: &RustConnection, root: Window) -> Result<Vec<Window>, String> {
    let client_list = atom(connection, "_NET_CLIENT_LIST")?;
    if let Some(list) = property(connection, root, client_list)
        .and_then(|reply| reply.value32().map(|values| values.collect::<Vec<_>>()))
    {
        if !list.is_empty() {
            return Ok(list);
        }
    }
    // No window manager publishes a client list: top-level windows are the
    // root's children.
    Ok(connection
        .query_tree(root)
        .map_err(|_| "X11 request failed".to_string())?
        .reply()
        .map_err(|_| "X11 request failed".to_string())?
        .children)
}

/// Raise and focus the X11 window of process `pid` titled `title`.
pub(super) fn activate(pid: u32, title: &str) -> Result<(), String> {
    let (connection, screen_index) = connect()?;
    let root = connection
        .setup()
        .roots
        .get(screen_index)
        .ok_or_else(|| "the X11 display has no screen".to_string())?
        .root;
    let net_wm_pid = atom(&connection, "_NET_WM_PID")?;
    let net_wm_name = atom(&connection, "_NET_WM_NAME")?;
    let wm_name: u32 = AtomEnum::WM_NAME.into();
    let matches = |window: Window| {
        let owner = property(&connection, window, net_wm_pid)
            .and_then(|reply| reply.value32().and_then(|mut values| values.next()));
        if pid != 0 && owner != Some(pid) {
            return false;
        }
        [net_wm_name, wm_name].into_iter().any(|name| {
            property(&connection, window, name)
                .is_some_and(|reply| !reply.value.is_empty() && reply.value == title.as_bytes())
        })
    };
    let target = candidates(&connection, root)?
        .into_iter()
        .find(|window| matches(*window))
        .ok_or_else(|| "the window has no matching X11 window".to_string())?;
    let supporting = atom(&connection, "_NET_SUPPORTING_WM_CHECK")?;
    let managed = property(&connection, root, supporting).is_some_and(|reply| reply.value_len > 0);
    let failed = |_| "X11 request failed".to_string();
    if managed {
        let active = atom(&connection, "_NET_ACTIVE_WINDOW")?;
        // Source indication 2: a pager-like tool acting for the user.
        let event = ClientMessageEvent::new(32, target, active, [2u32, 0, 0, 0, 0]);
        connection
            .send_event(
                false,
                root,
                EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                event,
            )
            .map_err(failed)?;
    } else {
        connection
            .configure_window(
                target,
                &ConfigureWindowAux::new().stack_mode(StackMode::ABOVE),
            )
            .map_err(failed)?;
        connection
            .set_input_focus(InputFocus::POINTER_ROOT, target, x11rb::CURRENT_TIME)
            .map_err(failed)?;
    }
    connection
        .flush()
        .map_err(|_| "X11 request failed".to_string())?;
    // Round trip so the requests are processed before the connection closes.
    connection
        .get_input_focus()
        .map_err(failed)?
        .reply()
        .map_err(|_| "X11 request failed".to_string())?;
    Ok(())
}

/// Hardware key codes for the given key symbols, in order.
pub(super) fn keycodes(keysyms: &[u32]) -> Result<Vec<u8>, String> {
    let (connection, _) = connect()?;
    let setup = connection.setup();
    let first = setup.min_keycode;
    let count = setup.max_keycode.saturating_sub(first).saturating_add(1);
    let mapping = connection
        .get_keyboard_mapping(first, count)
        .map_err(|_| "X11 request failed".to_string())?
        .reply()
        .map_err(|_| "X11 request failed".to_string())?;
    let per_code = usize::from(mapping.keysyms_per_keycode).max(1);
    keysyms
        .iter()
        .map(|wanted| {
            mapping
                .keysyms
                .chunks(per_code)
                .position(|symbols| symbols.first() == Some(wanted))
                .and_then(|index| u8::try_from(index).ok())
                .and_then(|index| first.checked_add(index))
                .ok_or_else(|| "a key of the chord is not on this keyboard layout".to_string())
        })
        .collect()
}
