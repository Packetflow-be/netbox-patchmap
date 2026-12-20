from netbox.api.routers import NetBoxRouter

from . import views

router = NetBoxRouter()
router.register('software', views.SoftwareViewSet)
router.register('installations', views.InstallationViewSet)
router.register('advisories', views.AdvisoryViewSet)
router.register('matches', views.AdvisoryMatchViewSet)

urlpatterns = router.urls
