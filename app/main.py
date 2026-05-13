"""
Bulut infratuzilmasi - Konteyner Orkestratsiya Tizimi
Real PostgreSQL ma'lumotlar bazasi bilan
"""

from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from contextlib import asynccontextmanager
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
from starlette.responses import Response
import asyncpg
import structlog
import uvicorn
import time
import os
import jwt
from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime, timedelta

log = structlog.get_logger()

REQUEST_COUNT = Counter("app_requests_total", "Jami so'rovlar", ["method", "endpoint", "status"])
REQUEST_DURATION = Histogram("app_request_duration_seconds", "So'rov davomiyligi", ["endpoint"])
DEPLOYMENT_COUNT = Counter("app_deployments_total", "Deploymentlar", ["namespace", "status"])

SECRET_KEY = os.getenv("JWT_SECRET_KEY", "super-secret-key-change-in-production")
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://admin:password123@localhost:5432/k8sdb")
ENVIRONMENT = os.getenv("ENVIRONMENT", "development")
APP_VERSION = os.getenv("APP_VERSION", "1.0.0")

db_pool = None

async def init_db(conn):
    await conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username VARCHAR(50) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(20) DEFAULT 'user',
            created_at TIMESTAMP DEFAULT NOW()
        )
    """)
    await conn.execute("""
        CREATE TABLE IF NOT EXISTS deployments (
            id SERIAL PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            namespace VARCHAR(50) DEFAULT 'production',
            image VARCHAR(255) NOT NULL,
            replicas INTEGER DEFAULT 1,
            status VARCHAR(20) DEFAULT 'Running',
            created_by VARCHAR(50),
            created_at TIMESTAMP DEFAULT NOW(),
            updated_at TIMESTAMP DEFAULT NOW()
        )
    """)
    await conn.execute("""
        CREATE TABLE IF NOT EXISTS deployment_logs (
            id SERIAL PRIMARY KEY,
            deployment_id INTEGER REFERENCES deployments(id),
            action VARCHAR(50) NOT NULL,
            performed_by VARCHAR(50),
            details TEXT,
            created_at TIMESTAMP DEFAULT NOW()
        )
    """)
    exists = await conn.fetchval("SELECT COUNT(*) FROM users WHERE username = $1", "admin")
    if not exists:
        import hashlib
        password_hash = hashlib.sha256("admin123".encode()).hexdigest()
        await conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3)",
            "admin", password_hash, "admin"
        )

@asynccontextmanager
async def lifespan(app: FastAPI):
    global db_pool
    try:
        db_pool = await asyncpg.create_pool(DATABASE_URL, min_size=2, max_size=10)
        async with db_pool.acquire() as conn:
            await init_db(conn)
        log.info("db.connected")
    except Exception as e:
        log.error("db.failed", error=str(e))
        raise
    yield
    if db_pool:
        await db_pool.close()

app = FastAPI(title="K8s Orkestratsiya Tizimi", version=APP_VERSION, lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
security = HTTPBearer()

@app.middleware("http")
async def metrics_middleware(request, call_next):
    start = time.time()
    response = await call_next(request)
    REQUEST_COUNT.labels(request.method, request.url.path, response.status_code).inc()
    REQUEST_DURATION.labels(request.url.path).observe(time.time() - start)
    return response

class TokenData(BaseModel):
    sub: str
    role: str = "user"

def create_token(data: dict, expires_minutes: int = 60) -> str:
    payload = data.copy()
    payload["exp"] = datetime.utcnow() + timedelta(minutes=expires_minutes)
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)) -> TokenData:
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        return TokenData(**payload)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token muddati o'tgan")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Notogri token")

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3)
    password: str = Field(..., min_length=6)

class DeploymentCreate(BaseModel):
    name: str = Field(..., min_length=2)
    namespace: str = Field(default="production")
    image: str
    replicas: int = Field(default=1, ge=1, le=20)

class DeploymentScale(BaseModel):
    replicas: int = Field(..., ge=0, le=50)

@app.get("/health", tags=["System"])
async def health():
    return {"status": "healthy", "version": APP_VERSION, "environment": ENVIRONMENT}

@app.get("/ready", tags=["System"])
async def readiness():
    try:
        async with db_pool.acquire() as conn:
            await conn.fetchval("SELECT 1")
        db_status = "ok"
    except Exception:
        db_status = "unavailable"
    return {"status": "ready", "checks": {"database": db_status, "api": "ok"}}

@app.get("/metrics", tags=["System"])
async def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.post("/auth/login", tags=["Auth"])
async def login(req: LoginRequest):
    import hashlib
    password_hash = hashlib.sha256(req.password.encode()).hexdigest()
    async with db_pool.acquire() as conn:
        user = await conn.fetchrow(
            "SELECT * FROM users WHERE username = $1 AND password_hash = $2",
            req.username, password_hash
        )
    if not user:
        raise HTTPException(status_code=401, detail="Notogri username yoki parol")
    token = create_token({"sub": user["username"], "role": user["role"]})
    return {"access_token": token, "token_type": "bearer", "role": user["role"]}

@app.get("/deployments", tags=["Deployments"])
async def list_deployments(namespace: Optional[str] = None, user: TokenData = Depends(verify_token)):
    async with db_pool.acquire() as conn:
        if namespace:
            rows = await conn.fetch("SELECT * FROM deployments WHERE namespace = $1 ORDER BY created_at DESC", namespace)
        else:
            rows = await conn.fetch("SELECT * FROM deployments ORDER BY created_at DESC")
    return {"total": len(rows), "deployments": [dict(row) for row in rows]}

@app.post("/deployments", tags=["Deployments"])
async def create_deployment(req: DeploymentCreate, user: TokenData = Depends(verify_token)):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin huquqi kerak")
    async with db_pool.acquire() as conn:
        exists = await conn.fetchval(
            "SELECT COUNT(*) FROM deployments WHERE name = $1 AND namespace = $2",
            req.name, req.namespace
        )
        if exists:
            raise HTTPException(status_code=400, detail=f"'{req.name}' allaqachon mavjud")
        row = await conn.fetchrow(
            "INSERT INTO deployments (name, namespace, image, replicas, created_by) VALUES ($1, $2, $3, $4, $5) RETURNING *",
            req.name, req.namespace, req.image, req.replicas, user.sub
        )
        await conn.execute(
            "INSERT INTO deployment_logs (deployment_id, action, performed_by, details) VALUES ($1, $2, $3, $4)",
            row["id"], "CREATE", user.sub, f"Image: {req.image}, Replicas: {req.replicas}"
        )
    DEPLOYMENT_COUNT.labels(req.namespace, "created").inc()
    return {"message": f"'{req.name}' yaratildi", "deployment": dict(row)}

@app.get("/deployments/{deployment_id}", tags=["Deployments"])
async def get_deployment(deployment_id: int, user: TokenData = Depends(verify_token)):
    async with db_pool.acquire() as conn:
        row = await conn.fetchrow("SELECT * FROM deployments WHERE id = $1", deployment_id)
    if not row:
        raise HTTPException(status_code=404, detail="Deployment topilmadi")
    return dict(row)

@app.patch("/deployments/{deployment_id}/scale", tags=["Deployments"])
async def scale_deployment(deployment_id: int, req: DeploymentScale, user: TokenData = Depends(verify_token)):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin huquqi kerak")
    async with db_pool.acquire() as conn:
        row = await conn.fetchrow(
            "UPDATE deployments SET replicas = $1, updated_at = NOW() WHERE id = $2 RETURNING *",
            req.replicas, deployment_id
        )
        if not row:
            raise HTTPException(status_code=404, detail="Deployment topilmadi")
        await conn.execute(
            "INSERT INTO deployment_logs (deployment_id, action, performed_by, details) VALUES ($1, $2, $3, $4)",
            deployment_id, "SCALE", user.sub, f"Replicas: {req.replicas}"
        )
    return {"message": f"Replika soni {req.replicas} ga ozgartirildi", "deployment": dict(row)}

@app.delete("/deployments/{deployment_id}", tags=["Deployments"])
async def delete_deployment(deployment_id: int, user: TokenData = Depends(verify_token)):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin huquqi kerak")
    async with db_pool.acquire() as conn:
        row = await conn.fetchrow("DELETE FROM deployments WHERE id = $1 RETURNING *", deployment_id)
        if not row:
            raise HTTPException(status_code=404, detail="Deployment topilmadi")
    DEPLOYMENT_COUNT.labels(row["namespace"], "deleted").inc()
    return {"message": f"'{row['name']}' ochirildi"}

@app.get("/deployments/{deployment_id}/logs", tags=["Deployments"])
async def get_logs(deployment_id: int, user: TokenData = Depends(verify_token)):
    async with db_pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT * FROM deployment_logs WHERE deployment_id = $1 ORDER BY created_at DESC",
            deployment_id
        )
    return {"deployment_id": deployment_id, "logs": [dict(row) for row in rows]}

@app.get("/stats", tags=["System"])
async def get_stats(user: TokenData = Depends(verify_token)):
    async with db_pool.acquire() as conn:
        total = await conn.fetchval("SELECT COUNT(*) FROM deployments")
        running = await conn.fetchval("SELECT COUNT(*) FROM deployments WHERE status = 'Running'")
        namespaces = await conn.fetch("SELECT namespace, COUNT(*) as count FROM deployments GROUP BY namespace")
    return {"total_deployments": total, "running": running, "namespaces": [dict(r) for r in namespaces]}

@app.get("/nodes", tags=["Cluster"])
async def list_nodes(user: TokenData = Depends(verify_token)):
    return {"nodes": [{"name": "minikube", "status": "Ready", "role": "control-plane", "version": "v1.35.1"}]}

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)