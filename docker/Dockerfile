FROM ubuntu:24.04

ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.3_build/ghidra_12.1.3_PUBLIC_20260817.zip
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl unzip openjdk-21-jdk-headless python3-venv graphviz \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fL --retry 3 "$GHIDRA_URL" -o /tmp/ghidra.zip \
    && echo "93a5d11a9ad510622acaaf908c556a7b9b764d338e78a7567f3689bf5081fd54  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv /opt/ghidra_*_PUBLIC /opt/ghidra \
    && rm /tmp/ghidra.zip

# Ban PUBLIC co the thieu decompiler native cho Linux arm64.
RUN set -e; cd /opt/ghidra/Ghidra/Features/Decompiler; \
    if [ "$(dpkg --print-architecture)" = arm64 ] && [ ! -x os/linux_arm_64/decompile ]; then \
        apt-get update; apt-get install -y --no-install-recommends g++ make; \
        make -C src/decompile/cpp -j2 ARCH_TYPE= -o xml.y -o grammar.y ghidra_opt; \
        install -D src/decompile/cpp/ghidra_opt os/linux_arm_64/decompile; \
        rm -rf src/decompile/cpp/ghi_opt src/decompile/cpp/ghidra_opt /var/lib/apt/lists/*; \
        apt-get purge -y --auto-remove g++ make; \
    fi

WORKDIR /odeob
COPY . .
RUN chmod +x ./odeob && python3 -m venv venv \
    && venv/bin/python -m pip install --no-cache-dir -r requirements.txt
ENTRYPOINT ["./odeob"]
