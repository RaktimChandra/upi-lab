FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY upilab ./upilab
RUN pip install --no-cache-dir . && useradd -m lab && mkdir /data && chown lab /data
USER lab
ENV UPILAB_DB=/data/upilab.db PORT=8077
EXPOSE 8077
CMD ["sh", "-c", "upilab serve --host 0.0.0.0 --port ${PORT} --db ${UPILAB_DB}"]
