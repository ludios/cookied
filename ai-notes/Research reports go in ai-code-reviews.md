# Research reports go in ai-code-reviews

On 2026-11-22, during a survey of the authentication code of other projects, the user asked for the per-project reports to be saved in `ai-code-reviews/` "so the work doesn't get lost". The result is `ai-code-reviews/auth-research/`: one file for each project, and a `README.md` with the conclusions.

- When research is split across subagents, give each one the path of its own report (`ai-code-reviews/<topic>/<project>.md`) and the format of its header, so that it writes the report itself and you don't retype it. Then write a `README.md` with the synthesis, and commit all of it.
- An inference that the user didn't state: this applies to research and review output in general, not only to that survey.
- Don't write a model's name into a report's header in advance; let each writer state its own. (On 2026-11-22, subagents started as `general-purpose` stated that they were Claude Opus 5.5.)
- Reference clones of other projects are in `~/cloned/`, where the user asked for them.
