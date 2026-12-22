FROM node:24-alpine AS interface
WORKDIR /interface
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM caddy:2-alpine
COPY --from=interface /interface/dist /srv
