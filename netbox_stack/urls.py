from django.urls import include, path

from utilities.urls import get_model_urls

from . import views

urlpatterns = [
    path('', views.OverviewView.as_view(), name='overview'),
    path('software/', include(get_model_urls('netbox_stack', 'software', detail=False))),
    path('software/<int:pk>/', include(get_model_urls('netbox_stack', 'software'))),
    path('installations/', include(get_model_urls('netbox_stack', 'installation', detail=False))),
    path('installations/<int:pk>/', include(get_model_urls('netbox_stack', 'installation'))),
]
