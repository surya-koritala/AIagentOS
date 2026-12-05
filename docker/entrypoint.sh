#!/bin/sh
# Starlings container entrypoint.
#
# The CLI reads its provider/model/URL ONLY from config.toml (there is no env
# var that selects the provider, and the Ollama base URL is stored in the
# api_keys."local" field of the TOML). So before running any command we render
# a config.toml from environment variables into XDG_CONFIG_HOME.
#
# Env vars consumed here (set sensible defaults in the Dockerfile / compose):
#   STARLINGS_LLM_PROVIDER  -> config.llm_provider   (default: local)
#   STARLINGS_MODEL         -> config.default_model  (default: llama3.2)
#   OLLAMA_BASE_URL       -> api_keys."local"      (the Ollama URL field)
#   STARLINGS_BACKUP_*      -> config.backup          (disabled by default)
#   STARLINGS_STORAGE_*     -> config.storage_encryption
#   STARLINGS_RECEIPT_SIGNING_KEY_PATH -> receipts.signing_key_path (a mounted
#                             secret outside the data volume; optional)
#   STARLINGS_WORKSPACE_ROOT -> sandbox.workspace_root (default: under the
#                             data directory)
#   STARLINGS_SANDBOX_ISOLATION -> sandbox.isolation (filesystem | process)
#
# Cloud-provider keys (AZURE_OPENAI_API_KEY / OPENAI_API_KEY /
# ANTHROPIC_API_KEY and friends) are read directly from the process
# environment by the CLI, so they are simply inherited — no TOML needed.
set -eu

# Pre-rename AGENTOS_* names are still read, with a deprecation warning on
# standard error; the STARLINGS_* name wins when both are set. Only names from
# this fixed list are expanded, and values are copied, never evaluated.
for LEGACY_SUFFIX in LLM_PROVIDER MODEL BACKUP_ENABLED BACKUP_ROOT \
    BACKUP_INTERVAL_SECONDS BACKUP_RUN_ON_START BACKUP_KEEP_LATEST \
    BACKUP_MAX_AGE_SECONDS BACKUP_SIGNING_KEY_PATH BACKUP_SIGNING_KEY_ID \
    STORAGE_ENCRYPTION_REQUIRED STORAGE_KEY_PATH STORAGE_KEY_ID \
    STORAGE_KEY_AUTO_GENERATE STORAGE_RETIRED_KEY_PATHS; do
    eval "LEGACY_SET=\${AGENTOS_$LEGACY_SUFFIX+x} CURRENT_SET=\${STARLINGS_$LEGACY_SUFFIX+x}"
    if [ -n "$LEGACY_SET" ]; then
        if [ -n "$CURRENT_SET" ]; then
            echo "warning: environment variable AGENTOS_$LEGACY_SUFFIX is ignored because STARLINGS_$LEGACY_SUFFIX is set; remove AGENTOS_$LEGACY_SUFFIX" >&2
        else
            echo "warning: environment variable AGENTOS_$LEGACY_SUFFIX is deprecated; rename it to STARLINGS_$LEGACY_SUFFIX (the old name will stop working in a future release)" >&2
            eval "STARLINGS_$LEGACY_SUFFIX=\$AGENTOS_$LEGACY_SUFFIX"
        fi
    fi
done

: "${XDG_CONFIG_HOME:=$HOME/.config}"
: "${XDG_DATA_HOME:=$HOME/.local/share}"
: "${STARLINGS_LLM_PROVIDER:=local}"
: "${STARLINGS_MODEL:=llama3.2}"
: "${OLLAMA_BASE_URL:=http://localhost:11434}"
: "${STARLINGS_BACKUP_ENABLED:=false}"
: "${STARLINGS_BACKUP_ROOT:=/backups}"
: "${STARLINGS_BACKUP_INTERVAL_SECONDS:=3600}"
: "${STARLINGS_BACKUP_RUN_ON_START:=true}"
: "${STARLINGS_BACKUP_KEEP_LATEST:=24}"
: "${STARLINGS_BACKUP_MAX_AGE_SECONDS:=604800}"
: "${STARLINGS_BACKUP_SIGNING_KEY_PATH:=}"
: "${STARLINGS_BACKUP_SIGNING_KEY_ID:=}"
: "${STARLINGS_STORAGE_ENCRYPTION_REQUIRED:=false}"
: "${STARLINGS_STORAGE_KEY_PATH:=}"
: "${STARLINGS_STORAGE_KEY_ID:=container-storage-1}"
: "${STARLINGS_STORAGE_KEY_AUTO_GENERATE:=false}"
: "${STARLINGS_STORAGE_RETIRED_KEY_PATHS:=}"
: "${STARLINGS_RECEIPT_SIGNING_KEY_PATH:=}"
: "${STARLINGS_WORKSPACE_ROOT:=}"
: "${STARLINGS_SANDBOX_ISOLATION:=filesystem}"

case "$STARLINGS_BACKUP_ENABLED" in
    1|true|yes) BACKUP_ENABLED=true ;;
    0|false|no) BACKUP_ENABLED=false ;;
    *)
        echo "error: STARLINGS_BACKUP_ENABLED must be true or false" >&2
        exit 1
        ;;
esac
case "$STARLINGS_BACKUP_RUN_ON_START" in
    1|true|yes) BACKUP_RUN_ON_START=true ;;
    0|false|no) BACKUP_RUN_ON_START=false ;;
    *)
        echo "error: STARLINGS_BACKUP_RUN_ON_START must be true or false" >&2
        exit 1
        ;;
esac
case "$STARLINGS_STORAGE_ENCRYPTION_REQUIRED" in
    1|true|yes) STORAGE_ENCRYPTION_REQUIRED=true ;;
    0|false|no) STORAGE_ENCRYPTION_REQUIRED=false ;;
    *)
        echo "error: STARLINGS_STORAGE_ENCRYPTION_REQUIRED must be true or false" >&2
        exit 1
        ;;
esac
case "$STARLINGS_STORAGE_KEY_AUTO_GENERATE" in
    1|true|yes) STORAGE_KEY_AUTO_GENERATE=true ;;
    0|false|no) STORAGE_KEY_AUTO_GENERATE=false ;;
    *)
        echo "error: STARLINGS_STORAGE_KEY_AUTO_GENERATE must be true or false" >&2
        exit 1
        ;;
esac
case "$STARLINGS_BACKUP_ROOT" in
    /*) ;;
    *)
        echo "error: STARLINGS_BACKUP_ROOT must be an absolute path" >&2
        exit 1
        ;;
esac
case "$STARLINGS_BACKUP_ROOT" in
    *[!A-Za-z0-9._/-]*)
        echo "error: STARLINGS_BACKUP_ROOT contains unsupported characters" >&2
        exit 1
        ;;
esac
for value in \
    "$STARLINGS_BACKUP_INTERVAL_SECONDS" \
    "$STARLINGS_BACKUP_KEEP_LATEST" \
    "$STARLINGS_BACKUP_MAX_AGE_SECONDS"
do
    case "$value" in
        ''|*[!0-9]*)
            echo "error: scheduled-backup numeric settings must contain only digits" >&2
            exit 1
            ;;
    esac
done
if [ -n "$STARLINGS_BACKUP_SIGNING_KEY_PATH" ] || [ -n "$STARLINGS_BACKUP_SIGNING_KEY_ID" ]; then
    if [ -z "$STARLINGS_BACKUP_SIGNING_KEY_PATH" ] || [ -z "$STARLINGS_BACKUP_SIGNING_KEY_ID" ]; then
        echo "error: STARLINGS_BACKUP_SIGNING_KEY_PATH and STARLINGS_BACKUP_SIGNING_KEY_ID must be set together" >&2
        exit 1
    fi
    case "$STARLINGS_BACKUP_SIGNING_KEY_PATH" in
        /*) ;;
        *)
            echo "error: STARLINGS_BACKUP_SIGNING_KEY_PATH must be an absolute path" >&2
            exit 1
            ;;
    esac
    case "$STARLINGS_BACKUP_SIGNING_KEY_PATH" in
        *[!A-Za-z0-9._/-]*)
            echo "error: STARLINGS_BACKUP_SIGNING_KEY_PATH contains unsupported characters" >&2
            exit 1
            ;;
    esac
    case "$STARLINGS_BACKUP_SIGNING_KEY_ID" in
        ''|*[!A-Za-z0-9._-]*)
            echo "error: STARLINGS_BACKUP_SIGNING_KEY_ID contains unsupported characters" >&2
            exit 1
            ;;
    esac
    if [ -L "$STARLINGS_BACKUP_SIGNING_KEY_PATH" ] || [ ! -f "$STARLINGS_BACKUP_SIGNING_KEY_PATH" ] || [ ! -r "$STARLINGS_BACKUP_SIGNING_KEY_PATH" ]; then
        echo "error: STARLINGS_BACKUP_SIGNING_KEY_PATH must be a readable regular file, not a symlink" >&2
        exit 1
    fi
fi
if [ "$BACKUP_ENABLED" = true ]; then
    if [ -L "$STARLINGS_BACKUP_ROOT" ]; then
        echo "error: STARLINGS_BACKUP_ROOT must not be a symlink" >&2
        exit 1
    fi
    mkdir -p "$STARLINGS_BACKUP_ROOT"
    if [ ! -d "$STARLINGS_BACKUP_ROOT" ] || [ ! -w "$STARLINGS_BACKUP_ROOT" ]; then
        echo "error: STARLINGS_BACKUP_ROOT must be a writable directory" >&2
        exit 1
    fi
fi
if [ "$STORAGE_ENCRYPTION_REQUIRED" = true ] && [ -z "$STARLINGS_STORAGE_KEY_PATH" ]; then
    echo "error: STARLINGS_STORAGE_KEY_PATH is required when storage encryption is required" >&2
    exit 1
fi
if [ -n "$STARLINGS_STORAGE_KEY_PATH" ]; then
    case "$STARLINGS_STORAGE_KEY_PATH" in
        /*) ;;
        *)
            echo "error: STARLINGS_STORAGE_KEY_PATH must be an absolute path" >&2
            exit 1
            ;;
    esac
    case "$STARLINGS_STORAGE_KEY_PATH" in
        *[!A-Za-z0-9._/-]*)
            echo "error: STARLINGS_STORAGE_KEY_PATH contains unsupported characters" >&2
            exit 1
            ;;
    esac
    case "$STARLINGS_STORAGE_KEY_ID" in
        ''|*[!A-Za-z0-9._-]*)
            echo "error: STARLINGS_STORAGE_KEY_ID contains unsupported characters" >&2
            exit 1
            ;;
    esac
    if [ ! -e "$STARLINGS_STORAGE_KEY_PATH" ] && [ "$STORAGE_KEY_AUTO_GENERATE" = true ]; then
        KEY_DIRECTORY=$(dirname "$STARLINGS_STORAGE_KEY_PATH")
        mkdir -p "$KEY_DIRECTORY"
        if ! starlingsctl storage-key-generate "$STARLINGS_STORAGE_KEY_ID" "$STARLINGS_STORAGE_KEY_PATH"; then
            if [ ! -f "$STARLINGS_STORAGE_KEY_PATH" ]; then
                echo "error: failed to generate storage key" >&2
                exit 1
            fi
        fi
    fi
    if [ -L "$STARLINGS_STORAGE_KEY_PATH" ] || [ ! -f "$STARLINGS_STORAGE_KEY_PATH" ] || [ ! -r "$STARLINGS_STORAGE_KEY_PATH" ]; then
        echo "error: STARLINGS_STORAGE_KEY_PATH must be a readable regular file, not a symlink" >&2
        exit 1
    fi
fi
if [ -n "$STARLINGS_STORAGE_RETIRED_KEY_PATHS" ]; then
    if [ -z "$STARLINGS_STORAGE_KEY_PATH" ]; then
        echo "error: STARLINGS_STORAGE_RETIRED_KEY_PATHS requires STARLINGS_STORAGE_KEY_PATH" >&2
        exit 1
    fi
    case "$STARLINGS_STORAGE_RETIRED_KEY_PATHS" in
        :*|*:|*::*)
            echo "error: STARLINGS_STORAGE_RETIRED_KEY_PATHS contains an empty entry" >&2
            exit 1
            ;;
    esac
    OLD_IFS=$IFS
    IFS=:
    for RETIRED_KEY_PATH in $STARLINGS_STORAGE_RETIRED_KEY_PATHS; do
        case "$RETIRED_KEY_PATH" in
            /*) ;;
            *)
                echo "error: retired storage key paths must be absolute" >&2
                exit 1
                ;;
        esac
        case "$RETIRED_KEY_PATH" in
            *[!A-Za-z0-9._/-]*)
                echo "error: retired storage key path contains unsupported characters" >&2
                exit 1
                ;;
        esac
        if [ "$RETIRED_KEY_PATH" = "$STARLINGS_STORAGE_KEY_PATH" ]; then
            echo "error: current storage key cannot also be retired" >&2
            exit 1
        fi
        if [ -L "$RETIRED_KEY_PATH" ] || [ ! -f "$RETIRED_KEY_PATH" ] || [ ! -r "$RETIRED_KEY_PATH" ]; then
            echo "error: each retired storage key must be a readable regular file, not a symlink" >&2
            exit 1
        fi
    done
    IFS=$OLD_IFS
fi
case "$STARLINGS_SANDBOX_ISOLATION" in
    filesystem|process) ;;
    *)
        echo "error: STARLINGS_SANDBOX_ISOLATION must be filesystem or process" >&2
        exit 1
        ;;
esac
for PATH_SETTING in RECEIPT_SIGNING_KEY_PATH WORKSPACE_ROOT; do
    eval "PATH_VALUE=\${STARLINGS_$PATH_SETTING}"
    if [ -n "$PATH_VALUE" ]; then
        case "$PATH_VALUE" in
            /*) ;;
            *)
                echo "error: STARLINGS_$PATH_SETTING must be an absolute path" >&2
                exit 1
                ;;
        esac
        case "$PATH_VALUE" in
            *[!A-Za-z0-9._/-]*)
                echo "error: STARLINGS_$PATH_SETTING contains unsupported characters" >&2
                exit 1
                ;;
        esac
    fi
done
if [ -n "$STARLINGS_RECEIPT_SIGNING_KEY_PATH" ]; then
    # The kernel also refuses a key other users can read; this check only
    # makes a missing mount fail with a clear message.
    if [ -L "$STARLINGS_RECEIPT_SIGNING_KEY_PATH" ] || [ ! -f "$STARLINGS_RECEIPT_SIGNING_KEY_PATH" ] || [ ! -r "$STARLINGS_RECEIPT_SIGNING_KEY_PATH" ]; then
        echo "error: STARLINGS_RECEIPT_SIGNING_KEY_PATH must be a readable regular file, not a symlink" >&2
        exit 1
    fi
fi

CONFIG_DIR="$XDG_CONFIG_HOME/starlings"
DATA_DIR="$XDG_DATA_HOME/starlings"
CONFIG_FILE="$CONFIG_DIR/config.toml"

mkdir -p "$CONFIG_DIR" "$DATA_DIR"

# Render config.toml. For the keyless path STARLINGS_LLM_PROVIDER=local makes the
# CLI register the Ollama adapter (the only provider with no key gate); the URL
# lives in api_keys."local" and the model in default_model.
cat > "$CONFIG_FILE" <<EOF
llm_provider = "$STARLINGS_LLM_PROVIDER"
default_model = "$STARLINGS_MODEL"
data_dir = "$DATA_DIR"
setup_complete = true

[api_keys]
local = "$OLLAMA_BASE_URL"

[backup]
enabled = $BACKUP_ENABLED
root = "$STARLINGS_BACKUP_ROOT"
interval_seconds = $STARLINGS_BACKUP_INTERVAL_SECONDS
run_on_start = $BACKUP_RUN_ON_START
keep_latest = $STARLINGS_BACKUP_KEEP_LATEST
max_age_seconds = $STARLINGS_BACKUP_MAX_AGE_SECONDS
EOF
if [ -n "$STARLINGS_BACKUP_SIGNING_KEY_PATH" ]; then
    printf 'signing_key_path = "%s"\nsigning_key_id = "%s"\n' \
        "$STARLINGS_BACKUP_SIGNING_KEY_PATH" \
        "$STARLINGS_BACKUP_SIGNING_KEY_ID" >> "$CONFIG_FILE"
fi
printf '\n[storage_encryption]\nrequired = %s\n' \
    "$STORAGE_ENCRYPTION_REQUIRED" >> "$CONFIG_FILE"
if [ -n "$STARLINGS_STORAGE_KEY_PATH" ]; then
    printf 'key_path = "%s"\n' "$STARLINGS_STORAGE_KEY_PATH" >> "$CONFIG_FILE"
fi
if [ -n "$STARLINGS_STORAGE_RETIRED_KEY_PATHS" ]; then
    printf 'retired_key_paths = [' >> "$CONFIG_FILE"
    OLD_IFS=$IFS
    IFS=:
    FIRST_RETIRED_KEY=true
    for RETIRED_KEY_PATH in $STARLINGS_STORAGE_RETIRED_KEY_PATHS; do
        if [ "$FIRST_RETIRED_KEY" = true ]; then
            FIRST_RETIRED_KEY=false
        else
            printf ', ' >> "$CONFIG_FILE"
        fi
        printf '"%s"' "$RETIRED_KEY_PATH" >> "$CONFIG_FILE"
    done
    IFS=$OLD_IFS
    printf ']\n' >> "$CONFIG_FILE"
fi
if [ -n "$STARLINGS_RECEIPT_SIGNING_KEY_PATH" ]; then
    printf '\n[receipts]\nsigning_key_path = "%s"\n' \
        "$STARLINGS_RECEIPT_SIGNING_KEY_PATH" >> "$CONFIG_FILE"
fi
printf '\n[sandbox]\nisolation = "%s"\n' "$STARLINGS_SANDBOX_ISOLATION" >> "$CONFIG_FILE"
if [ -n "$STARLINGS_WORKSPACE_ROOT" ]; then
    printf 'workspace_root = "%s"\n' "$STARLINGS_WORKSPACE_ROOT" >> "$CONFIG_FILE"
fi

# Convenience: allow `docker run <image> starlings ...`, `os-demo`, etc. to be
# passed as the bare binary name. Anything else is exec'd verbatim.
case "${1:-}" in
    starlings|starlings-server|starlingsctl|os-demo|os-benchmark|stress-test)
        exec "$@"
        ;;
    "")
        exec os-demo
        ;;
    *)
        exec "$@"
        ;;
esac
