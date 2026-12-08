# Contributing to trivy-dashboard

Thank you for your interest in contributing! This guide will help you get started.

## Development Setup

1. Fork and clone the repository
2. Create a virtual environment:
   ```bash
   python -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```
3. Start PostgreSQL and Redis (or use Docker Compose):
   ```bash
   docker compose up -d db redis
   ```
4. Copy and configure environment:
   ```bash
   cp .env.example .env
   # Edit .env with DISABLE_AUTH=true for development
   ```
5. Run the development server:
   ```bash
   flask run --debug
   ```

## Making Changes

1. Create a feature branch from `main`
2. Make your changes
3. Ensure all Python files compile: `python -m py_compile <file>`
4. Test your changes with Docker Compose:
   ```bash
   docker compose up --build
   ```
5. Submit a pull request

## Code Style

- Python: follow PEP 8
- JavaScript: use `var` declarations (ES5 compatibility for broad browser support)
- SQL: uppercase keywords, lowercase identifiers
- No inline credentials or secrets

## Reporting Issues

- Use GitHub Issues
- Include: steps to reproduce, expected behavior, actual behavior
- For security issues, please email directly instead of opening a public issue

## Areas for Contribution

- Additional CI/CD integration examples
- Helm chart for Kubernetes deployment
- Additional dashboard visualizations
- Performance improvements
- Documentation improvements
- Test coverage
