# TBMH-VDF Docker Environment with Official Security Testing
# Includes NIST SP 800-22, Dieharder, and ent for official testing

FROM python:3.11-slim

WORKDIR /app

# Install build dependencies and official test tools
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    libssl-dev \
    # Official randomness test tools
    dieharder \
    ent \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy project files
COPY . .

# Install the package in development mode
RUN pip install -e .

# Default command: run the demo
CMD ["python", "examples/basic_usage.py"]
