import yaml
from django.db import connection
from django.http import HttpResponse, HttpResponseRedirect
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth.decorators import login_required
from rest_framework.views import APIView
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from .models import Order


def product_search(request):
    term = request.GET.get("q", "")
    with connection.cursor() as cur:
        cur.execute("SELECT * FROM store_product WHERE name LIKE '%%{}%%'".format(term))
        rows = cur.fetchall()
    return HttpResponse(mark_safe("<p>Found " + str(len(rows)) + " for " + term + "</p>"))


@csrf_exempt
def update_email(request):
    request.user.email = request.POST["email"]
    request.user.save()
    return HttpResponse("ok")


def after_login(request):
    return HttpResponseRedirect(request.GET.get("next"))


@login_required
def order_detail(request, pk):
    order = Order.objects.get(pk=pk)
    return HttpResponse(order.summary)


class AdminOrdersView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        return Response(list(Order.objects.values()))


class ProfileView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response({"email": request.user.email})


def import_catalog(request):
    data = yaml.load(request.body)
    return HttpResponse(str(len(data)))
