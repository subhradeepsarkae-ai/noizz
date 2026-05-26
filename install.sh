#!/usr/bin/env bash
set -euo pipefail

NOIZZ_VERSION="0.1.0"
NOIZZ_REPO="subhradeepsarkae-ai/noizz"
NOIZZ_PROJECT="noizz"

print_bold() { printf "\033[1m%s\033[0m\n" "$1"; }
print_green() { printf "\033[32m%s\033[0m\n" "$1"; }
print_yellow() { printf "\033[33m%s\033[0m\n" "$1"; }
print_red() { printf "\033[31m%s\033[0m\n" "$1"; }

echo ""
print_bold "NOIZZ — Human Recon Engine"
echo ""

# Detect OS and architecture
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
    linux)   OS="linux" ;;
    darwin)  OS="darwin" ;;
    mingw*|msys*|cygwin*) OS="windows" ;;
    *)
        print_red "Unsupported OS: $OS"
        exit 1
        ;;
esac

case "$ARCH" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)
        print_red "Unsupported architecture: $ARCH"
        exit 1
        ;;
esac

# Determine binary name and extension
if [ "$OS" = "windows" ]; then
    BIN="noizz.exe"
    NZ_BIN="nz.exe"
else
    BIN="noizz"
    NZ_BIN="nz"
fi

# Install directory
if [ "$OS" = "windows" ]; then
    INSTALL_DIR="$HOME/.noizz/bin"
else
    INSTALL_DIR="$HOME/.noizz/bin"
fi

# Check for nmap
HAS_NMAP=0
if command -v nmap &>/dev/null; then
    HAS_NMAP=1
    print_green "  [OK] nmap detected"
else
    print_yellow "  [!] nmap not found"
    echo ""
    echo "  Noizz requires nmap for scanning."
    printf "  Install nmap now? [Y/n]: "
    read -r INSTALL_NMAP
    if [[ "$INSTALL_NMAP" =~ ^[Yy]?$ || -z "$INSTALL_NMAP" ]]; then
        case "$OS" in
            linux)
                if command -v apt-get &>/dev/null; then
                    print_yellow "  Installing nmap via apt..."
                    sudo apt-get update -qq && sudo apt-get install -y -qq nmap
                elif command -v dnf &>/dev/null; then
                    print_yellow "  Installing nmap via dnf..."
                    sudo dnf install -y nmap
                elif command -v pacman &>/dev/null; then
                    print_yellow "  Installing nmap via pacman..."
                    sudo pacman -Sy --noconfirm nmap
                elif command -v apk &>/dev/null; then
                    print_yellow "  Installing nmap via apk..."
                    sudo apk add nmap
                else
                    print_red "  Could not detect package manager."
                    print_red "  Please install nmap manually: https://nmap.org/download.html"
                    exit 1
                fi
                ;;
            darwin)
                if command -v brew &>/dev/null; then
                    print_yellow "  Installing nmap via Homebrew..."
                    brew install nmap
                else
                    print_red "  Homebrew not found. Install it first: https://brew.sh"
                    print_red "  Or install nmap manually: https://nmap.org/download.html"
                    exit 1
                fi
                ;;
            windows)
                print_yellow "  Downloading nmap installer..."
                NMAP_URL="https://nmap.org/dist/nmap-7.95-setup.exe"
                NMAP_INSTALLER="$HOME/nmap-setup.exe"
                if command -v curl &>/dev/null; then
                    curl -fsSL -o "$NMAP_INSTALLER" "$NMAP_URL"
                elif command -v wget &>/dev/null; then
                    wget -q -O "$NMAP_INSTALLER" "$NMAP_URL"
                else
                    print_red "  curl or wget required for download."
                    exit 1
                fi
                print_yellow "  Run the installer manually: $NMAP_INSTALLER"
                print_yellow "  Then add C:\\Program Files (x86)\\Nmap to your PATH."
                ;;
        esac
        # Re-check after install
        if command -v nmap &>/dev/null; then
            HAS_NMAP=1
            print_green "  [OK] nmap installed"
        fi
    else
        print_yellow "  Skipping nmap install. Run: noizz <target> quick (once nmap is available)"
    fi
fi
echo ""

# Download noizz binary
DOWNLOAD_URL="https://github.com/${NOIZZ_REPO}/releases/download/v${NOIZZ_VERSION}/${NOIZZ_PROJECT}_${OS}_${ARCH}.tar.gz"

echo "  Downloading Noizz v${NOIZZ_VERSION} for ${OS}/${ARCH}..."
mkdir -p "$INSTALL_DIR"

if command -v curl &>/dev/null; then
    curl -fsSL "$DOWNLOAD_URL" -o "$INSTALL_DIR/noizz.tar.gz" 2>/dev/null || {
        print_yellow "  Pre-built binary not available (v${NOIZZ_VERSION} for ${OS}/${ARCH})."
        print_yellow "  Building from source instead..."
        INSTALL_FROM_SOURCE=1
    }
elif command -v wget &>/dev/null; then
    wget -q -O "$INSTALL_DIR/noizz.tar.gz" "$DOWNLOAD_URL" 2>/dev/null || {
        print_yellow "  Pre-built binary not available. Building from source..."
        INSTALL_FROM_SOURCE=1
    }
else
    print_yellow "  No download tool found. Building from source..."
    INSTALL_FROM_SOURCE=1
fi

if [ "${INSTALL_FROM_SOURCE:-0}" = "1" ]; then
    if command -v cargo &>/dev/null; then
        print_yellow "  Cloning and building..."
        git clone --depth 1 "https://github.com/${NOIZZ_REPO}.git" "/tmp/noizz-build" 2>/dev/null || {
            print_red "  Git clone failed. Install Rust + Cargo and build manually:"
            print_red "    git clone https://github.com/${NOIZZ_REPO}.git"
            print_red "    cd ${NOIZZ_PROJECT} && cargo build --release"
            exit 1
        }
        cd "/tmp/noizz-build"
        cargo build --release 2>/dev/null || {
            print_red "  Build failed."
            exit 1
        }
        cp "target/release/$BIN" "$INSTALL_DIR/$BIN"
        rm -rf "/tmp/noizz-build"
        print_green "  Built from source successfully."
    else
        print_red "  Rust/Cargo not found. Install Rust: https://rustup.rs"
        exit 1
    fi
else
    cd "$INSTALL_DIR"
    tar -xzf "noizz.tar.gz" 2>/dev/null || {
        print_red "  Extraction failed."
        exit 1
    }
    rm -f "noizz.tar.gz"
    print_green "  Downloaded successfully."
fi

chmod +x "$INSTALL_DIR/$BIN"

# Create nz symlink/alias
if [ "$OS" = "windows" ]; then
    cp "$INSTALL_DIR/$BIN" "$INSTALL_DIR/$NZ_BIN" 2>/dev/null || true
else
    ln -sf "$INSTALL_DIR/$BIN" "$INSTALL_DIR/$NZ_BIN" 2>/dev/null || true
fi

# Add to PATH
SHELL_PROFILE=""
case "${SHELL:-}" in
    */zsh) SHELL_PROFILE="$HOME/.zshrc" ;;
    */bash) SHELL_PROFILE="$HOME/.bashrc" ;;
    */fish) SHELL_PROFILE="$HOME/.config/fish/config.fish" ;;
esac

if [ -n "$SHELL_PROFILE" ]; then
    if ! grep -q "$INSTALL_DIR" "$SHELL_PROFILE" 2>/dev/null; then
        echo "" >> "$SHELL_PROFILE"
        echo "# Noizz" >> "$SHELL_PROFILE"
        case "${SHELL}" in
            */fish) echo "fish_add_path $INSTALL_DIR" >> "$SHELL_PROFILE" ;;
            *) echo "export PATH=\"\$PATH:$INSTALL_DIR\"" >> "$SHELL_PROFILE" ;;
        esac
        echo "  Added to PATH in $SHELL_PROFILE"
    fi
else
    echo ""
    print_yellow "  Add Noizz to your PATH manually:"
    echo "    export PATH=\"\$PATH:$INSTALL_DIR\""
fi

echo ""
print_bold "NOIZZ v${NOIZZ_VERSION} installed!"
echo ""
echo "  Binary:     $INSTALL_DIR/$BIN"
echo "  Symlink:    $INSTALL_DIR/$NZ_BIN"
echo ""
echo "  Quick start:"
echo "    noizz scanme.nmap.org quick"
echo "    nz scanme.nmap.org quick"
echo ""
echo "  Help:"
echo "    noizz --help"
echo "    noizz scanme.nmap.org web"
echo ""

if [ "$HAS_NMAP" = "0" ]; then
    print_yellow "  [!] Note: nmap is still not detected. Install it for full functionality."
    echo ""
fi
