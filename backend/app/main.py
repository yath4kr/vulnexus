from fastapi import FastAPI, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session
from app.database.dependencies import get_db
from app.routers.vulnerability import router as vulnerability_router

app = FastAPI(
    title = "Vulnexus",
    version = "1.0.1"
)

app.include_router(vulnerability_router)

@app.get("/health")
def health_check():
    return {"status" : "healthy"}

@app.get("/test-db")
def test_database(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))

    return {"status": "Database connection successful"}
