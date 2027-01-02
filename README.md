# Backend Engineering Made Simple

[Read the book](https://janeshsutharios.github.io/Backend-Playground-Book/)

Short lessons in FastAPI, PostgreSQL and SQLAlchemy using JFoodGo, a food delivery example.

## Add a chapter

1. Edit a lesson here in [chapters](chapters/) or create a file such as `chapters/sqlalchemy/relationships.qmd`. Start with a JFoodGo question, show runnable code, explain the line that matters and close with a practice question.
   - Include a short side-by-side comparison table using the lesson’s example. Pair SQL with SQLAlchemy when both apply.
   - Place a visible **Remember** line immediately before the practice question. Give readers one concrete cue they can recall without reopening the code.
   - Keep the main idea visible and put code in closed `<details class="lesson-code">` blocks with a specific `<summary>` for each step. See [refresh rotation](chapters/auth/refresh.qmd). Keep its excerpts in sync with [the runnable example](examples/tokens.py).
2. For a new chapter, add its relative path to [the table of contents](_quarto.yml). Link to other lessons using relative paths from the chapter.
3. Optionally run `quarto preview` from the repository root to check your changes locally.
4. Push or merge to `main`. [Publish book](https://github.com/janeshsutharios/Backend-Playground-Book/actions/workflows/pages.yml) automatically rebuilds the website and deploys it to GitHub Pages.
