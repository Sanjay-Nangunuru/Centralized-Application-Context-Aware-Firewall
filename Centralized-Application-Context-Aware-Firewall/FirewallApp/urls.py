# firewall/urls.py

from django.urls import path
from . import views

urlpatterns = [
    # Add this line to handle the root URL (http://127.0.0.1:8000/)
    path('', views.index, name='home'),
    path("index.html", views.index, name="index"),
    path("Register.html", views.Register, name="Register"),
    path("RegisterAction", views.RegisterAction, name="RegisterAction"),
    path("UserLogin.html", views.UserLogin, name="UserLogin"),
    path("UserLoginAction", views.UserLoginAction, name="UserLoginAction"),
    path("AnalyzeTraffic.html", views.AnalyzeTraffic, name="AnalyzeTraffic"),
    path("AnalyzeTrafficAction", views.AnalyzeTrafficAction, name="AnalyzeTrafficAction"),
    path("MisinformationTool.html", views.MisinformationTool, name="MisinformationTool"),
    path("MisinformationToolAction", views.MisinformationToolAction, name="MisinformationToolAction"),
]
