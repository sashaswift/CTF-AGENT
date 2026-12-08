FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_CACHE_DIR=1

# 常用 CTF 工具。部分工具在不同 Debian 源中名称可能变化，构建失败时可按 README 调整。
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    wget \
    git \
    file \
    binutils \
    nmap \
    sqlmap \
    binwalk \
    steghide \
    tshark \
    john \
    john-data \
    hashcat \
    ruby-full \
    php-cli \
    build-essential \
    libimage-exiftool-perl \
    openssh-client \
    netcat-openbsd \
    unzip \
    p7zip-full \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m pip install --upgrade pip \
    && python3 -m pip install pwntools requests pycryptodome dirsearch \
    && gem install zsteg

# 口令字典：优先下载 rockyou（medium 级），失败则回退到 john-data 自带的列表。
# 爆破登录哈希前必须确认 /usr/share/wordlists/rockyou.txt 存在；无 GPU 时用 john 而非 hashcat。
RUN mkdir -p /usr/share/wordlists \
    && (wget -q --timeout=90 -O /tmp/rockyou.tar.gz \
        "https://github.com/danielmiessler/SecLists/raw/master/Passwords/Leaked-Databases/rockyou.txt.tar.gz" \
        && tar -xzf /tmp/rockyou.tar.gz -C /tmp \
        && find /tmp -maxdepth 1 -name "rockyou*.txt" -exec mv {} /usr/share/wordlists/rockyou.txt \; \
        && rm -f /tmp/rockyou.tar.gz) \
        || true \
    && [ -s /usr/share/wordlists/rockyou.txt ] \
        || cp /usr/share/john/password.lst /usr/share/wordlists/rockyou.txt \
    && wc -l /usr/share/wordlists/rockyou.txt


    
WORKDIR /work
CMD ["sleep", "infinity"]
