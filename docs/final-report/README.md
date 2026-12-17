# Final project report

[Esdras_Final_Project_Report.pdf](Esdras_Final_Project_Report.pdf) is the final report for the F26 Network and Cyber
Security project (VulnFlow), dated 16.12.2026. It replaces the earlier draft in [`docs/report/`](../report/).

## Building from source

```sh
pdflatex main && bibtex main && pdflatex main && pdflatex main
```

`Sections/numbers.tex` and `Sections/charts/bench.dat` are generated from
`bench/results/compare-heldout4.jsonl` by `python3 tools/mknumbers.py` (needs the repository's `.venv`).
