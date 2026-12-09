# Entity 360 container image (Azure Container Apps, or Docker on one PC). Build: docker build -t ghcr.io/your-org/entity-360:<tag> .
#
# Two stages: npm installs the packages in "deps", and the final image gets only the installed packages. The final image
# has npm, npx and corepack removed (the app never calls them, and the npm CLI carries its own vulnerable packages), and
# takes the Alpine security fixes the base image is still missing. Settings come from environment variables at run
# time, never from the image.
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

FROM node:22-alpine
RUN apk upgrade --no-cache \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
ENV NODE_ENV=production PORT=8080 HOST=0.0.0.0
WORKDIR /app
COPY package.json package-lock.json ./
COPY --from=deps /app/node_modules ./node_modules
COPY server ./server
COPY public ./public
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:8080/').then(r=>process.exit(r.status<500?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server/index.mjs"]
