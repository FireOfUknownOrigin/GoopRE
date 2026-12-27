FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -q && apt-get install -y -q --no-install-recommends \
      openjdk-25-jdk-headless unzip p7zip-full file binutils xxd jq curl ca-certificates \
      yara upx-ucl gdb strace ltrace python3-venv python3-pip build-essential \
      radare2 apktool \
    && rm -rf /var/lib/apt/lists/*

ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip
RUN curl -fsSL -o /tmp/ghidra.zip "$GHIDRA_URL" \
    && unzip -q /tmp/ghidra.zip -d /opt && mv /opt/ghidra_* /opt/ghidra && rm /tmp/ghidra.zip \
    && sed -i "s|^JAVA_HOME_OVERRIDE=.*|JAVA_HOME_OVERRIDE=/usr/lib/jvm/java-25-openjdk-amd64|" /opt/ghidra/support/launch.properties \
    && ln -s /opt/ghidra/support/analyzeHeadless /usr/local/bin/analyzeHeadless

ARG JADX_URL=https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip
RUN curl -fsSL -o /tmp/jadx.zip "$JADX_URL" \
    && unzip -q /tmp/jadx.zip -d /opt/jadx && rm /tmp/jadx.zip \
    && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx

RUN python3 -m venv /opt/goop-venv \
    && /opt/goop-venv/bin/pip install -q --no-cache-dir --upgrade pip \
    && /opt/goop-venv/bin/pip install -q --no-cache-dir \
         pefile pyelftools capstone lief yara-python z3-solver oletools androguard angr

RUN useradd -m -s /bin/bash goop && install -d -o goop -g goop /home/goop/work \
    && install -d -m 750 /samples

CMD ["sleep", "infinity"]
