# Research reports go in ai-code-reviews

On 2026-11-22, during a survey of the authentication code of other projects, the user asked for the per-project reports to be saved in `ai-code-reviews/` "so the work doesn't get lost". The result is `ai-code-reviews/auth-research/`: a report for each large project, `smaller-references.md` for the small ones, and a `README.md` with the conclusions.

- When research is split across subagents, give each one the path of its own report (`ai-code-reviews/<topic>/<name>.md`) and the format of its header, so that it writes the report itself and you don't retype it. Let each writer state its own model in the header; don't write a model's name in advance.
- Write the synthesis to `ai-code-reviews/<topic>/README.md`.
- Before committing, check the claims that the synthesis relies on against the code. The survey's first commit (`acff85feccfb`) needed two commits of corrections (`51341cc3a7ba`, `9ecbbc89952d`).
- The user asked for this only for that survey; applying it to other research is an inference. It doesn't apply to commit reviews, which `review-commits` saves in `~/.ai-code-reviews/`.
- On xclank, the survey's reference clones are in `~/cloned/`, where the user asked for them.
