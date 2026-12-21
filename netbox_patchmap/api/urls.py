from netbox.api.routers import NetBoxRouter

from . import views

router = NetBoxRouter()
router.register('software', views.SoftwareViewSet)
router.register('installations', views.InstallationViewSet)
router.register('advisories', views.AdvisoryViewSet)
router.register('matches', views.AdvisoryMatchViewSet)
router.register('todos', views.TodoViewSet)
router.register('expected-runs', views.ExpectedRunViewSet)

urlpatterns = router.urls
