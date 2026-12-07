# Shared runtime image for the embedded server collector and remote agents.
FROM python:3.12-slim-bookworm

ARG APP_UID=1000
ARG APP_GID=1000

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# The application invokes these probe utilities directly.
RUN apt-get update && apt-get install --no-install-recommends -y ca-certificates iproute2 iputils-arping iputils-ping libcap2-bin && \
    setcap cap_net_raw+ep /usr/bin/ping && setcap cap_net_raw+ep /usr/bin/arping && \
    rm -rf /var/lib/apt/lists/*
RUN test "${APP_UID}" -gt 0 && test "${APP_GID}" -gt 0 && \
    groupadd --gid "${APP_GID}" soc-discovery && \
    useradd --uid "${APP_UID}" --gid "${APP_GID}" --home-dir /var/lib/network-monitor --no-create-home --shell /usr/sbin/nologin soc-discovery && \
    install -d -o "${APP_UID}" -g "${APP_GID}" /var/lib/network-monitor /var/lib/network-monitor-agent

WORKDIR /opt/network-monitor
COPY backend/ ./backend/
COPY static/ ./static/
COPY monitor.py ./

USER ${APP_UID}:${APP_GID}
ENTRYPOINT ["python3", "-m", "backend.app"]
