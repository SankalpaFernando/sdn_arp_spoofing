FROM python:3.9-slim

RUN apt-get update && apt-get install -y \
    iproute2 iputils-ping net-tools tcpdump \
    && rm -rf /var/lib/apt/lists/*

# Install ryu first
RUN pip install ryu

# Then force reinstall compatible eventlet version
RUN pip install --force-reinstall eventlet==0.30.3

WORKDIR /app

ENTRYPOINT ["ryu-manager"]
