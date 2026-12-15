ARG MIHOMO_IMAGE=metacubex/mihomo:v1.19.33
FROM ${MIHOMO_IMAGE} AS compiler
FROM python:3.12-slim
LABEL org.opencontainers.image.title="Mihomo Manager" org.opencontainers.image.version="1.0.0"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY --from=compiler /mihomo /usr/local/bin/mihomo
RUN /usr/local/bin/mihomo -v
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --create-home appuser && mkdir /data && chown appuser:appuser /data
COPY app ./app
USER 10001:10001
# Fail the image build if the real compiler or round trip is broken.
RUN python -c "from app.compiler import compile_mrs; compile_mrs([]); compile_mrs(['example.com', '+.example.net'])"
RUN python -c "from app.sources import ip_mrs, EMPTY_IP; ip_mrs([EMPTY_IP]); ip_mrs(['192.0.2.0/24','2001:db8::/32'])"
EXPOSE 8080
CMD ["sh","-c","umask 077; exec uvicorn app.main:app --host 0.0.0.0 --port 8080 --workers 1 --no-access-log --no-proxy-headers"]
