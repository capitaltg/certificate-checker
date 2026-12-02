# Node + Chromium image used to run the thea-ui unit tests headlessly.
FROM node:22
RUN apt-get update && apt-get install -y --no-install-recommends chromium \
    && rm -rf /var/lib/apt/lists/*
ENV CHROME_BIN=/usr/bin/chromium
