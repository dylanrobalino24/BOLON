FROM node:24-bookworm-slim
WORKDIR /app
COPY package.json server.cjs ./
COPY public ./public
ENV NODE_ENV=production
CMD ["node","server.cjs"]
