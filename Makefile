.PHONY: install test api dashboard demo

install:
	pip install -r requirements.txt

test:
	pytest tests/

api:
	uvicorn cspm.api.app:app --host 0.0.0.0 --port 8000

dashboard:
	streamlit run dashboard/app.py

demo:
	python scripts/demo.py
