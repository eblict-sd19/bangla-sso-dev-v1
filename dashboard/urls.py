from django.urls import path

from . import views

app_name = "dashboard"

urlpatterns = [
    path("stats/", views.StatsView.as_view(), name="stats"),
    path("users/", views.UserListView.as_view(), name="user-list"),
    path("users/<uuid:pk>/", views.UserDetailView.as_view(), name="user-detail"),
    path("users/<uuid:pk>/logout/", views.ForceLogoutView.as_view(), name="user-logout"),
    path("users/<uuid:pk>/set-password/", views.SetPasswordView.as_view(), name="user-set-password"),
    path("users/<uuid:pk>/unlock/", views.UnlockView.as_view(), name="user-unlock"),
    path("users/<uuid:pk>/send-password-reset/", views.SendPasswordResetView.as_view(), name="user-password-reset"),
    path("services/", views.ServiceListCreateView.as_view(), name="service-list"),
    path("services/user-counts/", views.ServiceUserCountsView.as_view(), name="service-user-counts"),
    path("services/<int:pk>/", views.ServiceDetailView.as_view(), name="service-detail"),
    path("services/<int:pk>/rotate-secret/", views.ServiceRotateSecretView.as_view(), name="service-rotate-secret"),
    path("login-activity/", views.LoginActivityView.as_view(), name="login-activity"),
    path("lockouts/", views.LockoutListView.as_view(), name="lockouts"),
    path("audit-log/", views.AuditLogListView.as_view(), name="audit-log"),
    path("user-activity/", views.UserActivityListView.as_view(), name="user-activity"),
]
