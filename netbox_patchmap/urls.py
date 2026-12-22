from django.urls import include, path

from utilities.urls import get_model_urls

from . import views

urlpatterns = [
    path('', views.OverviewView.as_view(), name='overview'),
    path('packages/', views.PackagesView.as_view(), name='packages'),
    path('software/', include(get_model_urls('netbox_patchmap', 'software', detail=False))),
    path('software/<int:pk>/', include(get_model_urls('netbox_patchmap', 'software'))),
    path('installations/', include(get_model_urls('netbox_patchmap', 'installation', detail=False))),
    path('installations/<int:pk>/', include(get_model_urls('netbox_patchmap', 'installation'))),
    path('advisories/', include(get_model_urls('netbox_patchmap', 'advisory', detail=False))),
    path('advisories/<int:pk>/', include(get_model_urls('netbox_patchmap', 'advisory'))),
    path('matches/', include(get_model_urls('netbox_patchmap', 'advisorymatch', detail=False))),
    path('matches/<int:pk>/', include(get_model_urls('netbox_patchmap', 'advisorymatch'))),
    path('todos/', include(get_model_urls('netbox_patchmap', 'todo', detail=False))),
    path('todos/<int:pk>/', include(get_model_urls('netbox_patchmap', 'todo'))),
    path('expected-runs/', include(get_model_urls('netbox_patchmap', 'expectedrun', detail=False))),
    path('expected-runs/<int:pk>/', include(get_model_urls('netbox_patchmap', 'expectedrun'))),
]
