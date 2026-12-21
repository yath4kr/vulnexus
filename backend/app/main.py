from fastapi import FastAPI

app = FastAPI(
    title = "Vulnexus",
    version = "1.0.1"
)

@app.get("/health")
def health_check():
    return {"status" : "healthy"}
