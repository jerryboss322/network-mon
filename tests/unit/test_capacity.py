"""Unit tests for capacity planning and config governance."""

from __future__ import annotations

import pytest

from app.capacity.planning import (
    CapacityPoint,
    GrowthModel,
    Scenario,
    apply_scenarios,
    linear_regression,
    project_capacity,
    recommendation,
)
from app.capacity.templates import (
    ConfigTemplate,
    build_remediation,
    builtin_templates,
    compare_config,
    missing_variables,
    render_config,
)
from app.core.exceptions import ValidationError


class TestForecasting:
    def test_linear_regression(self) -> None:
        points = [CapacityPoint(1, 10), CapacityPoint(2, 20), CapacityPoint(3, 30)]
        slope, intercept, r2 = linear_regression(points)
        assert slope == pytest.approx(10)
        assert intercept == pytest.approx(0)
        assert r2 == pytest.approx(1)

    def test_requires_two_points(self) -> None:
        with pytest.raises(ValidationError):
            project_capacity([CapacityPoint(1, 10)])

    def test_projection_and_breach(self) -> None:
        points = [CapacityPoint(1, 20), CapacityPoint(2, 30), CapacityPoint(3, 40)]
        result = project_capacity(points, horizon=5, threshold=70)
        assert result.model is GrowthModel.LINEAR
        assert result.projected[0] == pytest.approx(50)
        assert result.breach_period == 3
        assert result.headroom_pct <= 0

    def test_models(self) -> None:
        points = [CapacityPoint(1, 10), CapacityPoint(2, 12), CapacityPoint(3, 15)]
        for model in GrowthModel:
            result = project_capacity(points, horizon=4, model=model)
            assert len(result.projected) == 4

    def test_invalid_horizon(self) -> None:
        points = [CapacityPoint(1, 10), CapacityPoint(2, 12)]
        with pytest.raises(ValidationError):
            project_capacity(points, horizon=0)

    def test_recommendations(self) -> None:
        points = [CapacityPoint(1, 80), CapacityPoint(2, 95), CapacityPoint(3, 99)]
        result = project_capacity(points, horizon=3)
        advice = recommendation(result)
        assert any("expansion" in item or "headroom" in item for item in advice)


class TestScenarios:
    def test_scenario_multiplier_and_offset(self) -> None:
        result = apply_scenarios(
            [10.0, 20.0],
            [Scenario(name="optimised", multiplier=0.8, offset=-2, start_period=2)],
        )
        assert result["baseline"] == [10.0, 20.0]
        assert result["optimised"] == [10.0, 14.0]

    def test_scenario_dict_input(self) -> None:
        result = apply_scenarios([5.0], [{"name": "growth", "offset": 5}])
        assert result["growth"] == [10.0]


class TestTemplates:
    def test_builtin_templates_are_valid(self) -> None:
        templates = builtin_templates()
        assert {"snmp-v3", "syslog", "ntp"} <= {item.key for item in templates}
        for template in templates:
            template.validate()

    def test_render_and_missing_variables(self) -> None:
        template = ConfigTemplate(
            key="test",
            title="Test",
            body="hostname {{device.hostname}}\nip {{device.ip}}",
            variables=("device.hostname", "device.ip"),
        )
        template.validate()
        assert missing_variables(template.body, {"device": {"hostname": "rtr-1"}}) == ["device.ip"]
        rendered = template.render({"device": {"hostname": "rtr-1", "ip": "10.0.0.1"}})
        assert rendered == "hostname rtr-1\nip 10.0.0.1"

    def test_undeclared_variable_rejected(self) -> None:
        template = ConfigTemplate(key="bad", title="Bad", body="{{other}}", variables=())
        with pytest.raises(ValidationError):
            template.validate()

    def test_missing_value_rejected(self) -> None:
        template = ConfigTemplate(key="bad", title="Bad", body="{{value}}", variables=("value",))
        with pytest.raises(ValidationError):
            template.render({})

    def test_unknown_placeholder_left_untouched(self) -> None:
        assert render_config("{{missing}}", {}) == "{{missing}}"


class TestDrift:
    def test_compare_and_remediate(self) -> None:
        actual = {"snmp.user": "old", "ntp.server": "pool.ntp.org", "stale": "yes"}
        desired = {"snmp.user": "new", "ntp.server": "pool.ntp.org", "syslog.host": "log"}
        findings = compare_config(actual, desired)
        assert {item.path for item in findings} == {"snmp.user", "stale", "syslog.host"}
        steps = build_remediation(findings)
        assert [item.order for item in steps] == [1, 2, 3]
        assert any(item.requires_approval for item in steps)

    def test_no_drift(self) -> None:
        assert compare_config({"a": 1}, {"a": 1}) == []
        assert build_remediation([]) == []
