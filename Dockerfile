FROM python:3.10-slim

LABEL maintainer="reconGuru" \
      description="Modular automated recon framework for bug bounty hunters and pentesters"

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Network tools
    masscan \
    nmap \
    dnsutils \
    curl \
    wget \
    git \
    # Web fingerprinting
    whatweb \
    # Exploit DB  
    exploitdb \
    # Build tools (needed for some pip packages)
    gcc \
    g++ \
    build-essential \
    # SSL / misc
    ca-certificates \
    libssl-dev \
    libffi-dev \
    # Golang (required to install gowitness)
    golang \
    && rm -rf /var/lib/apt/lists/*

# Install gowitness
RUN go install github.com/sensepost/gowitness@latest 2>/dev/null || \
    wget -qO /usr/local/bin/gowitness \
    "https://github.com/sensepost/gowitness/releases/download/3.0.5/gowitness-linux-amd64" && \
    chmod +x /usr/local/bin/gowitness

# Ensure go bin is in PATH
ENV PATH="/root/go/bin:/usr/local/go/bin:${PATH}"

WORKDIR /app

# Copy and install Python dependencies first (cache layer)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy full project
COPY . .

# Install reconGuru as a CLI tool
RUN pip install --no-cache-dir -e .

# Create output and config directories
RUN mkdir -p /app/outputs /app/config

ENTRYPOINT ["reconGuru"]
CMD ["--help"]
