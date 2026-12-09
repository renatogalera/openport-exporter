# Stage 1: Build the application
FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS builder
ARG VERSION=""
ARG REVISION=""
ARG BRANCH=""
ARG DATE=""

# Set the working directory inside the container
WORKDIR /app

# Copy go.mod and go.sum files and download dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy the application source code
COPY . .

# Compile the binary
RUN go build -ldflags "-s -w \
    -X github.com/prometheus/common/version.Version=${VERSION} \
    -X github.com/prometheus/common/version.Revision=${REVISION} \
    -X github.com/prometheus/common/version.Branch=${BRANCH} \
    -X github.com/prometheus/common/version.BuildDate=${DATE}" \
    -o openport-exporter .

# Stage 2: Create the final image with the binary
# Keep the runtime on the same Debian release as the builder: the binary links
# against the builder's glibc.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# Apply pending Debian security updates, then install runtime packages only.
# nmap pulls in the libpcap runtime library; headers (libpcap-dev) are not needed
# at runtime and would drag linux-libc-dev/libc6-dev into the image.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends nmap libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

# Set environment variables
ENV PORT=9919

# Create a directory for the binary
WORKDIR /app/

# Copy the binary from the build stage
COPY --from=builder /app/openport-exporter .

# Create the non-root user. SYN and UDP scans open raw sockets inside the nmap
# child process, so CAP_NET_RAW goes on nmap (the exporter passes --privileged
# for those scans); the exporter binary itself needs no capability. The
# container must keep NET_RAW in its capability set (Docker's default).
RUN useradd -r -u 10001 -g root openport \
    && setcap cap_net_raw+eip /usr/bin/nmap

# Numeric UID so Kubernetes can verify runAsNonRoot.
USER 10001

# Expose the port the application will use
EXPOSE $PORT

# Command to run the application
CMD ["/app/openport-exporter"]
