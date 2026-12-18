# Exposure stage-1 service. Python standard library only: nothing is fetched at run time.
FROM python:3.12-slim-bullseye
WORKDIR /app
COPY app.py ./
ENV PORT=8080 \
    EXPOSURE_STATE_DIR=/data \
    PYTHONUNBUFFERED=1
RUN mkdir -p /data
EXPOSE 8080
CMD ["python", "-u", "app.py"]
