"""SkillsToolset variant with per-run skill visibility and a hard tool budget.

The stock ``SkillsToolset`` lets the model call ``load_skill`` freely: every
real skill name returns its full content, so "probing" different skill names
costs nothing and the model can spin on ``load_skill`` until it exhausts the
run's ``request_limit`` (observed in batch 20260826_184315: 49-52 load_skill
calls per run). ``list_skills`` has the same problem — repeated calls return
the same dict.

``GuardedSkillsToolset`` keeps the tool interface but enforces, per agent run
(keyed by ``ctx.run_id``):

- Skills named in ``ctx.deps.blocked_skill_names`` are completely invisible.
- ``list_skills`` answers at most once; repeat calls get a stop signal.
- At most ``max_skills_per_run`` DISTINCT skills may be loaded.
- Each distinct skill may be loaded at most once; repeat calls get
  "ALREADY LOADED" with a short pointer instead of the full content again.

Successful loads are also recorded in ``ctx.deps.loaded_skill_names`` so the
controller can verify that an agent selected a skill it actually inspected.
The controller must supply mutable set-like fields on its run deps; the fields
are deliberately absent from the user prompt so blocked names stay hidden.

Over-budget calls never raise ``ModelRetry`` (that burns retries and crashes
the workflow via ``UnexpectedModelBehavior``); they return explicit stop-signal
text instructing the model to proceed to generation immediately.
"""

from __future__ import annotations

from typing import Any

from pydantic_ai import RunContext
from pydantic_ai_skills import SkillsToolset

# Per-run budget state, keyed by run_id. Each entry is small (a set of skill
# names), so memory stays negligible.
_budget_by_run: dict[str, dict[str, Any]] = {}


class GuardedSkillsToolset(SkillsToolset):
    """SkillsToolset with per-run visibility and budgets on skill tools.

    Args mirror the parent class; ``max_skills_per_run`` bounds how many
    DISTINCT skills one agent run may load (default 2).
    """

    def __init__(self, *args: Any, max_skills_per_run: int = 2, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._max_skills_per_run = max_skills_per_run

    @staticmethod
    def _deps_value(ctx: RunContext[Any], key: str, default: Any) -> Any:
        deps = getattr(ctx, "deps", None)
        if deps is None:
            return default
        if isinstance(deps, dict):
            return deps.get(key, default)
        return getattr(deps, key, default)

    def _blocked_skill_names(self, ctx: RunContext[Any]) -> frozenset[str]:
        value = self._deps_value(ctx, "blocked_skill_names", frozenset())
        return frozenset(value or ())

    def _visible_skills(self, ctx: RunContext[Any]) -> dict[str, Any]:
        blocked = self._blocked_skill_names(ctx)
        return {
            name: skill
            for name, skill in self._skills.items()
            if name not in blocked
        }

    @staticmethod
    def _record_loaded_skill(ctx: RunContext[Any], skill_name: str) -> None:
        deps = getattr(ctx, "deps", None)
        if deps is None:
            return
        if isinstance(deps, dict):
            loaded = deps.setdefault("loaded_skill_names", set())
            loaded.add(skill_name)
            return
        loaded = getattr(deps, "loaded_skill_names", None)
        if loaded is None:
            loaded = set()
            try:
                setattr(deps, "loaded_skill_names", loaded)
            except (AttributeError, ValueError):
                return
        loaded.add(skill_name)

    async def get_instructions(self, ctx: RunContext[Any]) -> str | None:
        """Return generic usage guidance without leaking a skill catalog.

        The normal ``SkillsToolset`` injects every skill name and description
        into the system prompt. Visibility would then be inconsistent because
        a skill removed from ``list_skills`` could still be named in the prompt.
        For guarded transformation agents, the tool result is the authoritative
        catalog and is filtered per run.
        """
        del ctx
        return (
            "A per-run skill catalog is available. Call `list_skills` once to "
            "inspect only the transformation skills exposed for this run. Select "
            "the applicable skill by its description, call `load_skill` for that "
            "skill, and then produce the requested structured output. Do not infer "
            "or use skills that are not returned by `list_skills`."
        )

    def _register_list_skills(self) -> None:
        @self.tool
        async def list_skills(_ctx: RunContext[Any]) -> dict[str, str] | str:  # pyright: ignore[reportUnusedFunction]
            """Get an overview of all available skills and what they do.

            Returns:
                Dictionary mapping skill names to their descriptions.
                Empty dictionary if no skills are available.
            """
            run_id = _ctx.run_id or "default"
            state = _budget_by_run.setdefault(run_id, {"listed": False, "loaded": {}})
            if state["listed"]:
                return (
                    "[ALREADY_LISTED] You have already seen the full skill list with descriptions. "
                    "Re-listing will not change it. Pick only the skills required by the "
                    "agent's prompt and call load_skill, then generate immediately."
                )
            state["listed"] = True
            return {
                name: skill.description
                for name, skill in self._visible_skills(_ctx).items()
            }

    def _register_load_skill(self) -> None:
        @self.tool
        async def load_skill(ctx: RunContext[Any], skill_name: str) -> str:  # pyright: ignore[reportUnusedFunction]  # noqa: D417
            """Load complete instructions for one skill. BUDGETED: at most
            the configured number of distinct skills per run, each loadable ONCE. Over-budget calls
            return a stop signal instead of skill content — obey it and
            generate your output immediately.

            Args:
                skill_name: Exact name from your available skills list.
            """
            run_id = ctx.run_id or "default"
            state = _budget_by_run.setdefault(run_id, {"listed": False, "loaded": {}})
            visible_skills = self._visible_skills(ctx)

            if skill_name not in visible_skills:
                available = ", ".join(sorted(visible_skills.keys())) or "none"
                return (
                    f"[UNKNOWN_SKILL] '{skill_name}' is not available in this run. "
                    f"Available skills: {available}. Pick by description match from "
                    "the current list and load at most one more."
                )

            if skill_name in state["loaded"]:
                return (
                    f"[ALREADY_LOADED] '{skill_name}' content was already returned in this run. "
                    "Do not load it again. Apply its semantics and generate the output now."
                )

            if len(state["loaded"]) >= self._max_skills_per_run:
                loaded = ", ".join(sorted(state["loaded"])) or "none"
                return (
                    f"[SKILL_BUDGET_EXHAUSTED] You already loaded {self._max_skills_per_run} skills "
                    f"({loaded}) this run. Loading more is not allowed. Stop researching and "
                    "produce your output immediately using what you have."
                )

            state["loaded"][skill_name] = True
            self._record_loaded_skill(ctx, skill_name)
            return visible_skills[skill_name].content
