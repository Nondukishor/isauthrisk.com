FROM node:22-alpine

WORKDIR /app
ENV NODE_ENV=production \
    BIND_HOST=0.0.0.0 \
    PORT=4000

COPY --chown=node:node oidc.mjs server.mjs ui.html app.js style.css ./

USER node
EXPOSE 4000

HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||4000)+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.mjs"]
