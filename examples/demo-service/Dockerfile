# Minimal image for the container leg of the service-tunnels lifecycle demos
# (detection only: isContainer=true, control=null — the container runtime owns
# the lifecycle, no in-place orchestration).
FROM node:22-bookworm-slim
WORKDIR /app
COPY package.json service.mjs ./
COPY bin/ bin/
ENV PORT=30180
EXPOSE 30180
CMD ["node", "bin/st-demo-service.mjs"]
