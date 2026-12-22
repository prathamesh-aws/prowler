from unittest import mock

from kubernetes import client
from prowler.providers.kubernetes.services.rbac.rbac_service import Rbac
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)


def _role_binding(name, subjects):
    return client.V1RoleBinding(
        metadata=client.V1ObjectMeta(name=name, uid=f"{name}-uid", namespace="default"),
        role_ref=client.V1RoleRef(
            api_group="rbac.authorization.k8s.io", kind="Role", name="test-role"
        ),
        subjects=subjects,
    )


class TestRbacService:
    def test_list_role_bindings_without_subjects(self):
        with_subjects = _role_binding(
            "with-subjects", [client.RbacV1Subject(kind="User", name="test-user")]
        )
        without_subjects = _role_binding("without-subjects", None)

        with mock.patch.object(client, "RbacAuthorizationV1Api") as rbac_api:
            api = rbac_api.return_value
            api.list_cluster_role_binding.return_value.items = []
            api.list_cluster_role.return_value.items = []
            api.list_role_for_all_namespaces.return_value.items = []
            api.list_role_binding_for_all_namespaces.return_value.items = [
                with_subjects,
                without_subjects,
            ]
            rbac = Rbac(set_mocked_kubernetes_provider())

        assert set(rbac.role_bindings) == {"with-subjects-uid", "without-subjects-uid"}
        assert rbac.role_bindings["with-subjects-uid"].subjects[0].name == "test-user"
        assert rbac.role_bindings["without-subjects-uid"].subjects == []
