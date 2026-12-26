# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
# Digest recut after I8(b) engine-image rebuild. kali-rolling is a moving distro;
# the digest freezes the base used for THIS sandbox image.
# Go tools are built in their own stage on the same pinned base, so the Go toolchain and its
# module and build caches never reach the sandbox image. Only the binaries are copied in.
FROM kalilinux/kali-rolling:latest@sha256:c6d78f57ebfdd9fec428a8b04f74876e66fddd08dfd328c076224a552e7332a3 AS gobuilder
RUN apt-get update && \
    apt-get install -y kali-archive-keyring && \
    apt-get update && \
    apt-get install -y --no-install-recommends golang-go git ca-certificates
ENV GOBIN=/out/bin
RUN mkdir -p /out/bin && \
    go install -v -trimpath -ldflags="-s -w" github.com/projectdiscovery/httpx/cmd/httpx@v1.11.0 && \
    go install -v -trimpath -ldflags="-s -w" github.com/projectdiscovery/katana/cmd/katana@v1.7.0 && \
    go install -v -trimpath -ldflags="-s -w" github.com/projectdiscovery/interactsh/cmd/interactsh-client@v1.3.1

FROM kalilinux/kali-rolling:latest@sha256:c6d78f57ebfdd9fec428a8b04f74876e66fddd08dfd328c076224a552e7332a3

LABEL description="AI Agent Penetration Testing Environment with Comprehensive Automated Tools"

# Packages install no documentation, man pages or non-English translations, so no layer carries
# them. Each package's copyright file is still installed, as the image is redistributed.
RUN printf '%s\n' \
        'path-exclude=/usr/share/doc/*' \
        'path-include=/usr/share/doc/*/copyright' \
        'path-exclude=/usr/share/man/*' \
        'path-exclude=/usr/share/info/*' \
        'path-exclude=/usr/share/locale/*' \
        'path-include=/usr/share/locale/en*' \
        'path-include=/usr/share/locale/locale.alias' \
        > /etc/dpkg/dpkg.cfg.d/01-recon-slim

RUN apt-get update && \
    apt-get install -y kali-archive-keyring && \
    apt-get update && \
    apt-get upgrade -y && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# The agent user gets no sudo: the sandbox runs with no capabilities and no-new-privileges, and
# nothing in it may become root.
RUN useradd -m -u 1000 -s /bin/bash pentester && \
    touch /home/pentester/.hushlogin

RUN mkdir -p /home/pentester/tools /app/certs && \
    chown -R pentester:pentester /app/certs /home/pentester/tools

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    wget curl git vim nano unzip tar \
    apt-transport-https ca-certificates gnupg lsb-release \
    software-properties-common \
    gcc libc6-dev \
    python3 python3-pip python3-venv python3-setuptools \
    net-tools dnsutils whois \
    jq parallel ripgrep grep \
    less procps htop \
    iproute2 iputils-ping netcat-traditional \
    nmap ncat ndiff \
    sqlmap nuclei ffuf \
    nodejs npm pipx \
    libcap2-bin \
    gdb \
    libnss3-tools \
    chromium fonts-liberation && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*


# SANDBOX_CAIDO=0 builds the contained image: the Caido CLI, its client library, its notice and the
# script that drives it are never installed, so no layer holds them. Declared here, after the
# installations every variant shares, so SANDBOX_CAIDO=0 and =1 builds reuse those layers instead
# of repeating the Kali upgrade and tool installations for the same content.
ARG SANDBOX_CAIDO=1

# A throwaway proxy CA for the Docker path only: the entrypoint imports ca.p12 into Caido, and the
# contained pod mounts the gateway's CA at /app/certs/ca.crt instead, so the no-caido build ships
# neither the static key nor its trust entry.
USER pentester
RUN if [ "$SANDBOX_CAIDO" = 1 ]; then \
    openssl ecparam -name prime256v1 -genkey -noout -out /app/certs/ca.key && \
    openssl req -x509 -new -key /app/certs/ca.key \
    -out /app/certs/ca.crt \
    -days 3650 \
    -subj "/C=US/ST=CA/O=Security Testing/CN=Testing Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" && \
    openssl pkcs12 -export \
    -out /app/certs/ca.p12 \
    -inkey /app/certs/ca.key \
    -in /app/certs/ca.crt \
    -passout pass:"" \
    -name "Testing Root CA" && \
    chmod 644 /app/certs/ca.crt && \
    chmod 600 /app/certs/ca.key && \
    chmod 600 /app/certs/ca.p12; \
    fi

USER root
RUN if [ "$SANDBOX_CAIDO" = 1 ]; then cp /app/certs/ca.crt /usr/local/share/ca-certificates/ca.crt && \
    update-ca-certificates; \
    fi

# uv 0.12.10 — checksummed GitHub release (no install.sh pipe).
RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) UV_ARCH="x86_64"; UV_SHA="173d95a0c32d18c896c46ba6fafbf3cf9c14ab74b033f81b76c883ef492a976b" ;; \
        aarch64|arm64) UV_ARCH="aarch64"; UV_SHA="9ff6b9d4665edcdd3a88dcc73cd1eb641754deb927f14e8c62ebfde6bf4f5f5e" ;; \
        *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/uv.tgz "https://github.com/astral-sh/uv/releases/download/0.12.10/uv-${UV_ARCH}-unknown-linux-gnu.tar.gz"; \
    echo "${UV_SHA}  /tmp/uv.tgz" | sha256sum -c; \
    tar -xzf /tmp/uv.tgz -C /tmp; \
    install -m 0755 /tmp/uv /usr/local/bin/uv 2>/dev/null || install -m 0755 /tmp/uv-*/uv /usr/local/bin/uv; \
    rm -rf /tmp/uv.tgz /tmp/uv /tmp/uv-*

# tree-sitter CLI 0.27.0 as a checksummed release binary. The npm package is only a wrapper that
# downloads this binary at install time, and left none in the image (recon#2142).
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64) TS_ARCH="x64"; TS_SHA="20a1f39ec1c45f2211492dcb8881c802b643b554bb196869a29ac3778277fa77" ;; \
        aarch64|arm64) TS_ARCH="arm64"; TS_SHA="3a35a2dd961ad842384e982c75daf792c01d1a67e442fc3914d4de37bd8a59cb" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/tree-sitter.gz "https://github.com/tree-sitter/tree-sitter/releases/download/v0.27.0/tree-sitter-linux-${TS_ARCH}.gz"; \
    echo "${TS_SHA}  /tmp/tree-sitter.gz" | sha256sum -c; \
    gunzip -c /tmp/tree-sitter.gz > /tmp/tree-sitter; \
    install -m 0755 /tmp/tree-sitter /usr/local/bin/tree-sitter; \
    rm -f /tmp/tree-sitter /tmp/tree-sitter.gz; \
    curl -fsSL -o /tmp/tree-sitter-LICENSE "https://raw.githubusercontent.com/tree-sitter/tree-sitter/v0.27.0/LICENSE"; \
    echo "c5cfb43042b6b72045f4ba997834d0a7786d2793d91680868b5815b39f14fc78  /tmp/tree-sitter-LICENSE" | sha256sum -c; \
    install -D -m 0644 /tmp/tree-sitter-LICENSE /usr/share/doc/tree-sitter-cli/LICENSE; \
    rm -f /tmp/tree-sitter-LICENSE; \
    tree-sitter --version

USER pentester
WORKDIR /tmp

COPY --from=gobuilder --chown=pentester:pentester /out/bin/ /home/pentester/go/bin/

# nuclei-templates v10.4.8 (2026-08-24) — checksummed GitHub archive (no -update-templates).
RUN set -eux; \
    curl -fsSL -o /tmp/nuclei-templates.tgz "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v10.4.8.tar.gz"; \
    echo "53ae80d9bcfff638fbff62c4b730c436564b6bf5e05cf4f86a7eefe37c7ecc47  /tmp/nuclei-templates.tgz" | sha256sum -c; \
    tar -xzf /tmp/nuclei-templates.tgz -C /tmp; \
    rm -rf /home/pentester/nuclei-templates; \
    mv /tmp/nuclei-templates-10.4.8 /home/pentester/nuclei-templates; \
    rm -f /tmp/nuclei-templates.tgz
# Disable runtime template refresh so the vendored pack stays the pin. nuclei otherwise looks for
# templates under $HOME/.local, which is empty here and under the HOME=/tmp the engine runs with, so
# a scan with no -t loaded no templates at all.
ENV DISABLE_NUCLEI_TEMPLATES_AUTO_UPDATE=true \
    DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true \
    DISABLE_NUCLEI_TEMPLATES_GITHUB_DOWNLOAD=true \
    NUCLEI_TEMPLATES_DIR=/home/pentester/nuclei-templates

# A SecLists subset pinned to one commit, each file checked against wordlists.sha256. The sandbox reaches
# only the target, so the agent cannot fetch lists at runtime; the attempts tripped the RoE stop.
ARG SECLISTS_COMMIT=c1c46f91759826d6a5f67871525e662a2f3817e8
RUN --mount=type=bind,source=containers/wordlists.sha256,target=/mnt/wordlists.sha256 \
    set -eu; \
    dest=/home/pentester/tools/wordlists; \
    while read -r sum path; do \
        install -d "$dest/$(dirname "$path")"; \
        curl -fsSL -o "$dest/$path" "https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}/$path"; \
    done < /mnt/wordlists.sha256; \
    cd "$dest"; \
    sha256sum -c --quiet /mnt/wordlists.sha256; \
    test "$(find . -type f | wc -l)" -eq "$(wc -l < /mnt/wordlists.sha256)"

RUN pipx install dirsearch && \
    pipx inject dirsearch 'setuptools<81' && \
    rm -rf /home/pentester/.cache/pip /home/pentester/.cache/uv

ENV NPM_CONFIG_PREFIX=/home/pentester/.npm-global
RUN mkdir -p /home/pentester/.npm-global

RUN npm install -g retire@5.7.0 && \
    npm install -g eslint@10.10.0 && \
    npm install -g js-beautify@2.0.3 && \
    npm install -g @ast-grep/cli@0.45.3 && \
    npm install -g agent-browser@0.26.0 && \
    npm cache clean --force && \
    sg="$(find /home/pentester/.npm-global/lib/node_modules/@ast-grep -type f -name sg | head -n1)" && \
    if [ -n "$sg" ] && cmp -s "$sg" "$(dirname "$sg")/ast-grep"; then ln -sf ast-grep "$sg"; fi

# Rebrand shim: the always-loaded agent_browser skill (skills/tooling/agent_browser.md,
# injected into EVERY agent prompt) drives the CLI as `recon-browser`, but the upstream
# npm package installs the binary as `agent-browser`. Without this symlink every browser
# invocation is command-not-found, so the agent concludes "the browser tool isn't
# available" and falls back to curl/puppeteer — blind on any finding that needs a real
# browser to confirm (DOM XSS execution, UI/clickjacking, auth flows). Symlink so the
# branded name the agent is taught to call actually resolves in the sandbox PATH.
RUN ln -sfn /home/pentester/.npm-global/bin/agent-browser /home/pentester/.npm-global/bin/recon-browser

ENV AGENT_BROWSER_EXECUTABLE_PATH=/usr/bin/chromium
ENV AGENT_BROWSER_USER_AGENT="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
ENV AGENT_BROWSER_ARGS="--disable-blink-features=AutomationControlled,--no-first-run,--no-default-browser-check,--lang=en-US"
ENV AGENT_BROWSER_SCREENSHOT_DIR=/workspace/.agent-browser-screenshots
RUN /home/pentester/.npm-global/bin/agent-browser doctor --offline --quick

RUN set -eux; \
    TS_PARSER_DIR="/home/pentester/.tree-sitter/parsers"; \
    mkdir -p "${TS_PARSER_DIR}"; \
    pin_clone() { \
        url="$1"; dest="$2"; sha="$3"; \
        git clone --no-checkout "${url}" "${dest}"; \
        git -C "${dest}" checkout --detach "${sha}"; \
        rm -rf "${dest}/.git"; \
    }; \
    pin_clone https://github.com/tree-sitter/tree-sitter-java.git "${TS_PARSER_DIR}/tree-sitter-java" e10607b45ff745f5f876bfa3e94fbcc6b44bdc11; \
    pin_clone https://github.com/tree-sitter/tree-sitter-javascript.git "${TS_PARSER_DIR}/tree-sitter-javascript" 58404d8cf191d69f2674a8fd507bd5776f46cb11; \
    pin_clone https://github.com/tree-sitter/tree-sitter-python.git "${TS_PARSER_DIR}/tree-sitter-python" 26855eabccb19c6abf499fbc5b8dc7cc9ab8bc64; \
    pin_clone https://github.com/tree-sitter/tree-sitter-go.git "${TS_PARSER_DIR}/tree-sitter-go" 2346a3ab1bb3857b48b29d779a1ef9799a248cd7; \
    pin_clone https://github.com/tree-sitter/tree-sitter-bash.git "${TS_PARSER_DIR}/tree-sitter-bash" a06c2e4415e9bc0346c6b86d401879ffb44058f7; \
    pin_clone https://github.com/tree-sitter/tree-sitter-json.git "${TS_PARSER_DIR}/tree-sitter-json" 254c42a6476413b776221e03982ac8ae159eeb72; \
    pin_clone https://github.com/tree-sitter-grammars/tree-sitter-yaml.git "${TS_PARSER_DIR}/tree-sitter-yaml" a1c4812a73ec5e089de8e441fdea3a921e8d5079; \
    pin_clone https://github.com/tree-sitter/tree-sitter-typescript.git "${TS_PARSER_DIR}/tree-sitter-typescript" 75b3874edb2dc714fb1fd77a32013d0f8699989f; \
    if [ -d "${TS_PARSER_DIR}/tree-sitter-typescript/typescript" ]; then \
        ln -sfn "${TS_PARSER_DIR}/tree-sitter-typescript/typescript" "${TS_PARSER_DIR}/tree-sitter-typescript-typescript"; \
    fi; \
    if [ -d "${TS_PARSER_DIR}/tree-sitter-typescript/tsx" ]; then \
        ln -sfn "${TS_PARSER_DIR}/tree-sitter-typescript/tsx" "${TS_PARSER_DIR}/tree-sitter-typescript-tsx"; \
    fi; \
    tree-sitter init-config >/dev/null; \
    TS_CONFIG="/home/pentester/.config/tree-sitter/config.json"; \
    mkdir -p "$(dirname "${TS_CONFIG}")"; \
    [ -f "${TS_CONFIG}" ] || printf '{}\n' > "${TS_CONFIG}"; \
    TMP_CFG="$(mktemp)"; \
    jq --arg p "${TS_PARSER_DIR}" '.["parser-directories"] = ((.["parser-directories"] // []) + [$p] | unique)' "${TS_CONFIG}" > "${TMP_CFG}"; \
    mv "${TMP_CFG}" "${TS_CONFIG}"

WORKDIR /home/pentester/tools
RUN git clone --no-checkout https://github.com/aravind0x7/JS-Snooper.git && \
    git -C JS-Snooper checkout --detach 932704cbce1a04ebe89a558f395a6e474e01b15b && \
    chmod +x JS-Snooper/js_snooper.sh && \
    git clone --no-checkout https://github.com/xchopath/jsniper.sh.git && \
    git -C jsniper.sh checkout --detach 65d0b508dc88e6de3dfe6ac60e6d89eca22be686 && \
    chmod +x jsniper.sh/jsniper.sh && \
    git clone --no-checkout https://github.com/ticarpi/jwt_tool.git && \
    git -C jwt_tool checkout --detach 3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b && \
    chmod +x jwt_tool/jwt_tool.py

USER root

# The binary and its shipped source archive both come from this one version. The module sources
# the binary links are bundled by containers/trufflehog-source-bundle.sh, so a bump here fails that
# script until containers/trufflehog-source/MANIFEST is re-pinned.
ARG TRUFFLEHOG_VERSION=3.99.2
RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) TH_ARCH="amd64"; TH_SHA="3c7b0d1dc4278294269bfdd7594bca8bb28c78da0a4a06ad202ded37b48deca4" ;; \
        aarch64|arm64) TH_ARCH="arm64"; TH_SHA="929b81efffca752eafd58bf6f17bf725d354f338636a7bbbee65c086d2f9ddf3" ;; \
        *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/trufflehog.tgz "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${TH_ARCH}.tar.gz"; \
    echo "${TH_SHA}  /tmp/trufflehog.tgz" | sha256sum -c; \
    tar -xzf /tmp/trufflehog.tgz -C /tmp trufflehog; \
    install -m 0755 /tmp/trufflehog /usr/local/bin/trufflehog; \
    rm -f /tmp/trufflehog /tmp/trufflehog.tgz
RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) GITLEAKS_ARCH="x64"; GITLEAKS_SHA="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" ;; \
        aarch64|arm64) GITLEAKS_ARCH="arm64"; GITLEAKS_SHA="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080" ;; \
        *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/gitleaks.tgz "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_${GITLEAKS_ARCH}.tar.gz"; \
    echo "${GITLEAKS_SHA}  /tmp/gitleaks.tgz" | sha256sum -c; \
    tar -xzf /tmp/gitleaks.tgz -C /tmp; \
    install -m 0755 /tmp/gitleaks /usr/local/bin/gitleaks; \
    rm -f /tmp/gitleaks /tmp/gitleaks.tgz

RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) TRIVY_ARCH="64bit"; TRIVY_SHA="c7cbe3137fb8a48a17574bede3dd6beb16742d1e9772929940fc90082c39d9c0" ;; \
        aarch64|arm64) TRIVY_ARCH="ARM64"; TRIVY_SHA="e174dff2a6dba5e3ae41f8d0537a6324405bd08132497340304c6b20e0f16a1f" ;; \
        *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/trivy.tgz "https://github.com/aquasecurity/trivy/releases/download/v0.76.1/trivy_0.76.1_Linux-${TRIVY_ARCH}.tar.gz"; \
    echo "${TRIVY_SHA}  /tmp/trivy.tgz" | sha256sum -c; \
    tar -xzf /tmp/trivy.tgz -C /tmp trivy; \
    install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    rm -f /tmp/trivy /tmp/trivy.tgz

# CVE-2026-111497: out-of-bounds write in the brotli decoder, fixed in Debian
# 1.2.0-4.1. Kali still ships 1.2.0-4, and node, curl and python3 here all load
# the shared libbrotlidec, so every HTTP client in the image would decode a
# malicious `Content-Encoding: br` response with the vulnerable code. Install
# the fixed Debian packages, checksummed against the Debian archive index. They come from the
# Debian snapshot archive: the live pool drops a version once a newer one lands, which 404s the build.
RUN set -eux; \
    ARCH="$(dpkg --print-architecture)"; \
    case "$ARCH" in \
        amd64) LIB_SHA="2d58db32250aa535e27c62e98451debd43b539aa026066806432e842d5b56c00"; PY_SHA="3b62003bf956337d2ae672b40174cd303e740ea0e013d8405e503a4b5abaf061" ;; \
        arm64) LIB_SHA="ff90055f0c42dc39fdf8f12d7f68c7da32da2ec90d0a49eb39e80b764988ee02"; PY_SHA="0923c03d9293e45cd8f744f1de5103b97603f0ae0c54b275d8f03ebf87b29750" ;; \
        *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/libbrotli1.deb "https://snapshot.debian.org/archive/debian/20261025T202701Z/pool/main/b/brotli/libbrotli1_1.2.0-4.1_${ARCH}.deb"; \
    curl -fsSL -o /tmp/python3-brotli.deb "https://snapshot.debian.org/archive/debian/20261025T202701Z/pool/main/b/brotli/python3-brotli_1.2.0-4.1_${ARCH}.deb"; \
    echo "${LIB_SHA}  /tmp/libbrotli1.deb" | sha256sum -c; \
    echo "${PY_SHA}  /tmp/python3-brotli.deb" | sha256sum -c; \
    dpkg -i /tmp/libbrotli1.deb /tmp/python3-brotli.deb; \
    rm -f /tmp/libbrotli1.deb /tmp/python3-brotli.deb; \
    test "$(dpkg-query -W -f='${Version}' libbrotli1)" = "1.2.0-4.1"; \
    node -e 'const z=require("zlib");z.brotliDecompressSync(z.brotliCompressSync(Buffer.from("ok")))'

# Opengrep (LGPL-2.1) replaces Semgrep for the agent's SAST skill, as a
# checksummed release binary. Its complete source ships as a separate bundle
# built from this version (containers/opengrep-source-bundle.sh), so a bump here
# fails that script until containers/opengrep-source/MANIFEST is re-pinned.
ARG OPENGREP_VERSION=1.31.0
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64) OG_ARCH="x86"; OG_SHA="dbbe3c2058dbe600c449a8ba22ea79a1643a6660658400090d0323a8d0d31147" ;; \
        aarch64|arm64) OG_ARCH="aarch64"; OG_SHA="2b713a29a00237f85408b83002fc111db5b94c7fa8d263f0a93184a960655d9d" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/opengrep "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_manylinux_${OG_ARCH}"; \
    echo "${OG_SHA}  /tmp/opengrep" | sha256sum -c; \
    install -m 0755 /tmp/opengrep /usr/local/bin/opengrep; \
    rm -f /tmp/opengrep; \
    opengrep --version
# The offline community ruleset is Semgrep, Inc.'s, licensed LGPL-2.1 plus a
# Commons Clause that bars providing it to third parties for a fee, hosting
# included. It stays out of the image unless the build opts in, once that use
# is cleared. The Apache-2.0 Strix rules below always ship.
ARG OPENGREP_COMMUNITY_RULES=0
RUN set -eux; \
    mkdir -p /opt/opengrep-rules; \
    if [ "${OPENGREP_COMMUNITY_RULES}" = "1" ]; then \
        curl -fsSL -o /tmp/opengrep-rules.tgz "https://codeload.github.com/opengrep/opengrep-rules/tar.gz/f1d2b562b414783763fd02a6ed2736eaed622efa"; \
        echo "9a5f1cd5c625418cc1c776120123e2d4371df9bb66e099426b17c3488e13619d  /tmp/opengrep-rules.tgz" | sha256sum -c; \
        tar -xzf /tmp/opengrep-rules.tgz --strip-components=1 -C /opt/opengrep-rules; \
        rm -f /tmp/opengrep-rules.tgz; \
        cd /opt/opengrep-rules; \
        rm -rf .github scripts stats; \
        find . -maxdepth 1 -type f ! -name LICENSE -delete; \
        find . -mindepth 2 -type f \( ! \( -name '*.yaml' -o -name '*.yml' \) -o -name '*.test.yaml' -o -name '*.test.yml' -o -name '.*' \) -delete; \
        grep -rlZ 'license: proprietary' . | xargs -0 -r rm -f; \
        find . -type d -empty -delete; \
    fi; \
    chmod -R a+rX /opt/opengrep-rules
COPY containers/opengrep-rules/ /opt/opengrep-rules/strix/
RUN chmod -R a+rX /opt/opengrep-rules/strix

USER pentester

RUN pipx install bandit && \
    rm -rf /home/pentester/.cache/pip /home/pentester/.cache/uv

RUN npm install -g jshint && \
    npm cache clean --force

USER root

RUN apt-get autoremove -y && \
    apt-get autoclean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

ENV PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:$PATH"
ENV VIRTUAL_ENV="/app/.venv"

WORKDIR /app

# SANDBOX_CAIDO=0 builds the contained image: the Caido CLI, its client library, its notice and the
# script that drives it are never installed, so no layer holds them. Each step below runs only when
# the argument is 1, because a later delete would leave the bytes in the earlier layer.
ARG CAIDO_VERSION=0.56.0
# Checksums from https://caido.download/releases/v0.56.0/*.tar.gz.sha256 (match nixpkgs SRI).
RUN set -eux; \
    case "$SANDBOX_CAIDO" in 0|1) ;; *) echo "SANDBOX_CAIDO must be 0 or 1, not '$SANDBOX_CAIDO'" >&2; exit 1 ;; esac; \
    [ "$SANDBOX_CAIDO" = 1 ] || exit 0; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) CAIDO_ARCH="x86_64"; CAIDO_SHA="1bc13f1ad558cd333924890d9d09b73f1cdf6726b7855265cd4c4ddece0211d3" ;; \
        aarch64|arm64) CAIDO_ARCH="aarch64"; CAIDO_SHA="5fe8c37ac0435ce5924014cf035902686051be86831824744e435636a62d3689" ;; \
        *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    wget -O /tmp/caido-cli.tar.gz "https://caido.download/releases/v${CAIDO_VERSION}/caido-cli-v${CAIDO_VERSION}-linux-${CAIDO_ARCH}.tar.gz"; \
    echo "${CAIDO_SHA}  /tmp/caido-cli.tar.gz" | sha256sum -c; \
    tar -xzf /tmp/caido-cli.tar.gz -C /tmp; \
    install -m 0755 /tmp/caido-cli /usr/local/bin/caido-cli; \
    rm -f /tmp/caido-cli.tar.gz /tmp/caido-cli

ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

RUN mkdir -p /workspace && chown -R pentester:pentester /workspace /app

USER pentester
RUN python3 -m venv /app/.venv && \
    { [ "$SANDBOX_CAIDO" != 1 ] || /app/.venv/bin/pip install --no-cache-dir caido-sdk-client; } && \
    /app/.venv/bin/pip install --no-cache-dir -r /home/pentester/tools/jwt_tool/requirements.txt && \
    printf '%s\n' \
        '#!/bin/bash' \
        'exec /app/.venv/bin/python /home/pentester/tools/jwt_tool/jwt_tool.py "$@"' \
        > /home/pentester/.local/bin/jwt_tool && \
    chmod +x /home/pentester/.local/bin/jwt_tool

COPY --chown=pentester:pentester LICENSE NOTICE NOTICE.CHANGES /usr/share/doc/samtek-strix/
ENV PYTHONPATH=/opt/recon-python

RUN echo 'export PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:$PATH"' >> /home/pentester/.bashrc && \
    echo 'export PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:$PATH"' >> /home/pentester/.profile

USER root
# Bind mounts, not COPY: the inputs below include the Caido notice and client script, which a contained
# build must not leave in any layer. Without SANDBOX_CAIDO the notice is dropped from the checked
# list and from the install, and the client script is not installed.
RUN --mount=type=bind,source=containers/notices,target=/mnt/notices \
    --mount=type=bind,source=containers/check-notices.sh,target=/mnt/check-notices.sh \
    --mount=type=bind,source=strix/tools/proxy/caido_api.py,target=/mnt/caido_api.py \
    set -eu; \
    cp -R /mnt/notices /tmp/standalone-notices; \
    test "$(cat /mnt/notices/seclists/VERSION)" = "$SECLISTS_COMMIT"; \
    tools="gitleaks opengrep seclists trivy trufflehog uv"; \
    install -d -o pentester -g pentester /opt/recon-python; \
    if [ "$SANDBOX_CAIDO" = 1 ]; then \
        tools="caido-cli $tools"; \
        install -o pentester -g pentester -m 0644 /mnt/caido_api.py /opt/recon-python/caido_api.py; \
    else \
        rm -rf /tmp/standalone-notices/caido-cli; \
        grep -v ' caido-cli/' /mnt/notices/SHA256SUMS > /tmp/standalone-notices/SHA256SUMS; \
    fi; \
    sh /mnt/check-notices.sh /tmp/standalone-notices; \
    cd /tmp/standalone-notices; \
    cp -R $tools /usr/share/doc/; \
    rm -rf /tmp/standalone-notices
RUN curl -fsSL "https://codeload.github.com/trufflesecurity/trufflehog/tar.gz/refs/tags/v${TRUFFLEHOG_VERSION}" -o /usr/share/doc/trufflehog/source.tar.gz && \
    echo "acce1a028575040a7ff95456111fd5ea4c7c4282ac55705de10b7fa52c7a37b3  /usr/share/doc/trufflehog/source.tar.gz" | sha256sum -c
# The Docker entrypoint starts the Caido CLI and waits for it. The contained image has none, so its
# entrypoint refuses to start; the Kubernetes pod sets its own command and never runs either.
RUN --mount=type=bind,source=containers,target=/mnt/containers \
    if [ "$SANDBOX_CAIDO" = 1 ]; then entry=docker-entrypoint.sh; else entry=docker-entrypoint-nocaido.sh; fi; \
    install -m 0755 "/mnt/containers/$entry" /usr/local/bin/docker-entrypoint.sh
COPY --chmod=0644 containers/proxy-profile.sh /etc/profile.d/proxy.sh
# The browser calls nothing on its own: flags the wrapper sources, and policy launch arguments cannot override.
COPY --chmod=0644 containers/chromium-background /etc/chromium.d/recon-background
COPY --chmod=0644 containers/chromium-policy.json /etc/chromium/policies/managed/recon.json
# The browser scope policy's refusal listener (strix/runtime/browser_scope.py). install, not COPY:
# COPY --chmod would also make the new directory unreadable to the agent.
RUN --mount=type=bind,source=containers/browser-refusals.py,target=/mnt/browser-refusals.py \
    install -D -m 0644 /mnt/browser-refusals.py /usr/local/lib/recon/browser-refusals.py
# sqlmap may only read: one test can change or delete every row of a table (containers/sqlmap/limit.py).
COPY --chmod=0644 containers/sqlmap/ /usr/local/lib/recon/sqlmap/
RUN chmod 0755 /usr/local/lib/recon/sqlmap && \
    python3 -I /usr/local/lib/recon/sqlmap/limit.py /usr/share/sqlmap

# The sandbox runs with every capability dropped and no-new-privileges, so a file capability only
# makes its binary fail to exec. Kali's nmap wrapper and profile force --privileged raw scans for a
# non-root user; run nmap directly so it falls back to connect scans.
# The entrypoint runs as pentester and writes the proxy settings and a Java trust store copy to
# /var/lib/recon-sandbox, which root shells never load. The system stores stay root-owned.
# System paths only, and any getcap diagnostic or failure fails the audit rather than reading as clean.
RUN /usr/sbin/getcap -r / | /usr/bin/awk '{print $1}' | /usr/bin/xargs -r -n1 /usr/sbin/setcap -r && \
    caps="$(/usr/sbin/getcap -r / 2>&1)" && test -z "$caps" && \
    rm -f /etc/profile.d/nmap.sh && \
    printf '#!/bin/sh\nexec /usr/lib/nmap/nmap "$@"\n' > /usr/local/bin/nmap && \
    chmod 0755 /usr/local/bin/nmap && \
    install -d -o pentester -g pentester -m 0755 /var/lib/recon-sandbox && \
    if getent group sudo | grep -qw pentester || command -v sudo >/dev/null; then exit 1; fi && \
    test "$(id -u pentester):$(id -g pentester)" = 1000:1000
# The Docker client refuses an image without this label: an older entrypoint needs sudo, which
# no-new-privileges blocks, so the sandbox would never become ready.
LABEL recon.sandbox.unprivileged="1"

# wapiti submits every form it finds and puts SQL conditions into form fields by default (recon#5031).
# A later package could pull it back in, so the build stops if it is here.
RUN if command -v wapiti || dpkg-query -W wapiti 2>/dev/null || python3 -c "import wapitiCore" 2>/dev/null; then \
        echo "wapiti must not be in this image" >&2; exit 1; fi

# gospider requests a link in the same step as it finds it, a delete link too. arjun guesses names such
# as disable=security. naabu cannot use a proxy, so in a contained run it finds nothing. wafw00f sends
# attack text that cannot be turned off (recon#5174).
RUN for tool in naabu arjun gospider wafw00f; do \
        if command -v "$tool"; then echo "$tool must not be in this image" >&2; exit 1; fi; done

# The contained image fails its build if anything of Caido is left in it: a file or directory with its
# name, a Python or Debian package, or a notice. Runs last, over the finished filesystem.
RUN --mount=type=bind,source=containers/check-no-caido.sh,target=/mnt/.recon-image-audit.sh \
    if [ "$SANDBOX_CAIDO" != 1 ]; then sh /mnt/.recon-image-audit.sh /; fi

USER pentester
WORKDIR /workspace

ENTRYPOINT ["docker-entrypoint.sh"]
