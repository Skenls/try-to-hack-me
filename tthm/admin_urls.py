from django.conf import settings
from django.urls import path

from . import operator

urlpatterns = [
    path("admin/", operator.dashboard, name="dashboard"),
    path("admin/accounts/<int:pk>/block", operator.moderate, {"action": "block"}, name="block"),
    path("admin/accounts/<int:pk>/unblock", operator.moderate, {"action": "unblock"}, name="unblock"),
    path("admin/accounts/<int:pk>/revoke", operator.moderate, {"action": "revoke"}, name="revoke"),
    path("admin/posts/<int:pk>/delete", operator.moderate, {"action": "delete-post"}, name="delete_post"),
]

if settings.LOCAL:
    urlpatterns += [
        path("admin/login", operator.local_login, name="operator_login"),
        path("admin/logout", operator.local_logout, name="operator_logout"),
    ]

handler400 = "tthm.middleware.bad_request"
