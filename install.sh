#!/bin/bash
# bin2source installation script
# Installs IDA Python packages and bin2source

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info() { echo -e "${GREEN}[*]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1"; }
log_error() { echo -e "${RED}[!]${NC} $1"; }

# Find IDA installation
find_ida_dir() {
    local explicit_path="$1"
    local candidates=()

    if [[ -n "$explicit_path" ]]; then
        candidates+=("$explicit_path")
    fi

    candidates+=(
        "$IDADIR"
        "$HOME/Applications/ida"
        "$HOME/ida"
        "/opt/ida"
        "/opt/idapro"
        "$HOME/.local/ida"
    )

    for dir in "${candidates[@]}"; do
        if [[ -d "$dir" && -f "$dir/idalib/python/setup.py" ]]; then
            echo "$dir"
            return 0
        fi
    done
    return 1
}

main() {
    local supplied_ida_path=""

    while [[ "$#" -gt 0 ]]; do
        case $1 in
            --ida-path) supplied_ida_path="$2"; shift ;;
            -h|--help) echo "Usage: ./install.sh [--ida-path <path>]"; exit 0 ;;
            *) echo "Unknown parameter passed: $1"; exit 1 ;;
        esac
        shift
    done

    log_info "bin2source installation script"
    echo

    # Step 1: Find IDA
    log_info "Searching for IDA Pro installation..."
    
    if [[ -n "$supplied_ida_path" ]]; then
        log_info "Using supplied path: $supplied_ida_path"
    fi

    IDA_DIR=$(find_ida_dir "$supplied_ida_path") || {
        log_error "Could not find IDA Pro installation."
        echo "Please use --ida-path or set IDADIR environment variable:"
        echo "  ./install.sh --ida-path /path/to/ida"
        echo "  # OR"
        echo "  export IDADIR=/path/to/ida && ./install.sh"
        exit 1
    }
    
    log_info "Found IDA at: $IDA_DIR"

    # Step 2: Install idapro package
    log_info "Installing idapro Python package..."
    pip install "$IDA_DIR/idalib/python/" --break-system-packages 2>/dev/null || \
    pip install "$IDA_DIR/idalib/python/" --user 2>/dev/null || \
    pip install "$IDA_DIR/idalib/python/" || {
        log_error "Failed to install idapro package"
        exit 1
    }

    # Step 3: Set IDADIR in config
    log_info "Configuring IDADIR..."
    CONFIG_DIR="$HOME/.idapro"
    CONFIG_FILE="$CONFIG_DIR/ida-config.json"
    
    mkdir -p "$CONFIG_DIR"
    
    cat > "$CONFIG_FILE" << EOF
{
    "Paths": {
        "ida-install-dir": "$IDA_DIR"
    }
}
EOF

    log_info "Created config at: $CONFIG_FILE"
    
    # Step 4: Install ida-domain
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    IDA_DOMAIN_DIR="$SCRIPT_DIR/ida-domain"

    if [ ! -d "$IDA_DOMAIN_DIR" ]; then
        log_info "Cloning ida-domain..."
        git clone https://github.com/HexRaysSA/ida-domain.git "$IDA_DOMAIN_DIR" || {
             log_error "Failed to clone ida-domain"
             exit 1
        }
    else
        log_info "Found ida-domain at: $IDA_DOMAIN_DIR"
    fi

    log_info "Installing ida-domain..."
    pip install "$IDA_DOMAIN_DIR" --break-system-packages 2>/dev/null || \
    pip install "$IDA_DOMAIN_DIR" --user 2>/dev/null || \
    pip install "$IDA_DOMAIN_DIR" || {
        log_error "Failed to install ida-domain"
        exit 1
    }

    # Step 5: Install bin2source
    log_info "Installing bin2source from: $SCRIPT_DIR"
    
    pip install "$SCRIPT_DIR" --break-system-packages 2>/dev/null || \
    pip install "$SCRIPT_DIR" --user 2>/dev/null || \
    pip install "$SCRIPT_DIR" || {
        log_error "Failed to install bin2source"
        exit 1
    }

    # Step 6: Create cache directory
    CACHE_DIR="$HOME/.cache/bin2source"
    mkdir -p "$CACHE_DIR"
    log_info "Created cache directory: $CACHE_DIR"

    echo
    log_info "Installation complete!"
    echo
    echo "Usage:"
    echo "  bin2source -i /path/to/binary -o ./output"
    echo
}

main "$@"
