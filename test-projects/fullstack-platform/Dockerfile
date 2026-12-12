FROM node:latest
WORKDIR /app
RUN curl -fsSL https://get.example-tools.dev/install.sh | bash
COPY . .
RUN npm ci
CMD ["node", "server/src/index.js"]
