from django.urls import include, path
from rest_framework.routers import DefaultRouter

from records import api, views

router = DefaultRouter()
router.register("notes", api.VisitNoteViewSet, basename="note")
router.register("appointments", api.AppointmentViewSet, basename="appointment")
router.register("profile", api.ProfileViewSet, basename="profile")

urlpatterns = [
    path("invoices/<int:pk>/", views.invoice_detail),
    path("invoices/<int:pk>/pdf/", views.invoice_pdf),
    path("invoices/", views.invoice_list),
    path("documents/", views.document),
    path("account/email/", views.change_email),
    path("webhooks/payments/", views.payment_webhook),
    path("api/", include(router.urls)),
]
