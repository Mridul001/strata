# Strata container image. Build: docker build -t strata:0.1.0 .   (or: gcloud builds submit --tag <registry>/strata:0.1.0)
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.13-slim
RUN useradd --uid 10001 --create-home --home-dir /home/strata strata \
 && mkdir -p /data && chown 10001:10001 /data
COPY --from=build /install /usr/local
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001
WORKDIR /data
ENTRYPOINT ["strata"]
CMD ["--help"]
