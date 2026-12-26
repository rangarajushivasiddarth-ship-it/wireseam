FROM node:22-alpine

WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .

ENV PORT=3100
EXPOSE 3100

CMD ["sh", "-c", "node bin/wireseam.js mcp --http --port ${PORT}"]
