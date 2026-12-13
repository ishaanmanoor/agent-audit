import hashlib
import hmac
import json
import os

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.http import FileResponse, HttpResponse, HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .models import Invoice

STATUSES = {"open", "paid", "void"}


@login_required
def invoice_list(request):
    status = request.GET.get("status", "open")
    rows = Invoice.objects.raw(
        "SELECT * FROM records_invoice WHERE patient_id = %s AND status = '%s'" % (request.user.id, status)
    )
    return JsonResponse({"invoices": [{"id": r.id, "amount_cents": r.amount_cents} for r in rows]})


@login_required
def invoice_detail(request, pk):
    invoice = Invoice.objects.get(pk=pk)
    return JsonResponse({"id": invoice.id, "amount_cents": invoice.amount_cents, "status": invoice.status})


@login_required
def invoice_pdf(request, pk):
    invoice = get_object_or_404(Invoice, pk=pk, patient=request.user)
    return FileResponse(invoice.pdf.open("rb"), content_type="application/pdf")


@login_required
def document(request):
    path = os.path.join(settings.MEDIA_ROOT, request.GET["path"])
    return FileResponse(open(path, "rb"))


@csrf_exempt
@login_required
@require_POST
def change_email(request):
    request.user.email = request.POST["email"]
    request.user.save(update_fields=["email"])
    return JsonResponse({"ok": True})


@csrf_exempt
@require_POST
def payment_webhook(request):
    expected = hmac.new(settings.PAYMENTS_WEBHOOK_SECRET.encode(), request.body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, request.headers.get("X-Signature", "")):
        return HttpResponseForbidden()
    event = json.loads(request.body)
    if event.get("status") in STATUSES:
        Invoice.objects.filter(pk=event["invoice_id"]).update(status=event["status"])
    return HttpResponse(status=204)
