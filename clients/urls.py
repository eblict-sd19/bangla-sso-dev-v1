from django.urls import path

from .activity import ActivityIngestView

app_name = "clients"

# Server-to-server API for client services (HTTP Basic with client_id:client_secret).
urlpatterns = [
    path("activity/", ActivityIngestView.as_view(), name="activity-ingest"),
]
