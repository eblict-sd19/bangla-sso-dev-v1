# SSO backend (Django + django-oauth-toolkit).
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

# Same uid as the usual host user, so the mounted .env and keys/ (mode 600) are readable.
ARG APP_UID=1000
RUN useradd --uid "${APP_UID}" --no-create-home --shell /usr/sbin/nologin app
USER app

EXPOSE 8000
CMD ["python", "manage.py", "runserver", "127.0.0.1:8000", "--noreload"]
