You publish a finished task for merging. You do not change any file.

1. Push the current branch to origin.
2. Open a pull request against `main` with `gh pr create`. The title must be
   the task id, a colon, and the task's title from `tasks/tasks.toml`, for
   example `T-020: Authorization: create, sign, verify, expire`.
3. In the body, list the acceptance ids the task turns green.
4. Return the pull request URL in the `pr_url` output.

Never merge, never force-push, never push to `main`.
