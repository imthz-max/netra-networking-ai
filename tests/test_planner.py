import json

import pytest
from pydantic import ValidationError

from netra.llm.contracts import Intent
from netra.planner import Plan, plan
from netra.tools.contracts import REGISTRY, Tool


@pytest.mark.parametrize("intent", list(Intent))
def test_plan_matches_scope_and_round_trips(intent: Intent) -> None:
    result = plan(intent)
    assert Plan.model_validate_json(result.model_dump_json()) == result
    assert len(result.tools) == len(set(result.tools))
    assert result.expected() == {tool: REGISTRY[tool].description for tool in result.tools}
    if intent == Intent.UNKNOWN:
        assert result.tools == ()
    elif intent in (Intent.DISCOVERY, Intent.SECURITY, Intent.TRAFFIC):
        assert Tool.INTERFACES in result.tools
        assert all(REGISTRY[tool].permission == "passive" for tool in result.tools)
    else:
        assert result.tools == (Tool.INTERFACES, Tool.ROUTE, Tool.DNS, Tool.TCP)


@pytest.mark.parametrize(
    "changes",
    [
        {"tools": ["interfaces", "route", "dns"]},
        {"tools": ["interfaces", "interfaces"]},
        {"tools": ["route", "interfaces"]},
        {"tools": ["interfaces"]},
        {"tools": ["shell"]},
        {"intent": "unknown"},
        {"target": "example.invalid"},
    ],
)
def test_reject_altered_plan(changes: dict[str, object]) -> None:
    data = plan(Intent.SECURITY).model_dump(mode="json")
    with pytest.raises(ValidationError):
        Plan.model_validate_json(json.dumps({**data, **changes}))
