from django.urls import path
from . import views

urlpatterns = [
    path('scan/', views.create_scan),
    path('task/<int:pk>/', views.task_detail),
    path('plugins/', views.plugins),
]
