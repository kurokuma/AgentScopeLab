ARG CRS_IMAGE
FROM ${CRS_IMAGE}
USER root
RUN mkdir -p /var/lib/lab-ingress && touch /var/lib/lab-ingress/waf.jsonl \
    && chown -R 101:101 /var/lib/lab-ingress && chmod 0644 /var/lib/lab-ingress/*.jsonl
RUN sed -i "1i load_module modules/ngx_http_js_module.so;" /etc/nginx/templates/nginx.conf.template
COPY infra/ingress/capture.js /etc/nginx/njs/capture.js
COPY infra/ingress/modsecurity.conf.template /etc/nginx/templates/conf.d/modsecurity.conf.template
COPY --chmod=755 infra/ingress/lab-policy.sh /docker-entrypoint.d/99-lab-policy.sh
USER nginx
