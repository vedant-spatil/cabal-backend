import logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(name)s] %(levelname)s: %(message)s')

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

logger = logging.getLogger(__name__)

from db.neo4j_client import neo4j_client
from api.routes import swarm, findings, graph, health

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Lifespan startup: Booting Cabal Backend...")
    print("Booting Cabal Backend...")
    
    print("Connecting to Neo4j and verifying schema constraints...")
    await neo4j_client.init_db()
    
    logger.info("Lifespan startup complete, yielding control to app")
    yield
    
    logger.info("Lifespan shutdown: Shutting down Cabal Backend...")
    print("Shutting down Cabal Backend...")
    print("Closing Neo4j connection...")
    await neo4j_client.close()

app = FastAPI(
    title="Cabal API",
    description="Red Team Swarm Orchestrator Backend",
    version="2.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",        # local dev (npm run dev)
        "http://localhost:5173",
        "http://cabal-frontend:3000",   # docker-compose internal
        "http://127.0.0.1:3000",        # alternative localhost
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
logger.debug("CORS middleware configured: origins=['http://localhost:3000'], credentials=True")

# Include API Routers
app.include_router(health.router)
logger.debug("Included router: health")
app.include_router(swarm.router)
logger.debug("Included router: swarm")
app.include_router(findings.router)
logger.debug("Included router: findings")
app.include_router(graph.router)
logger.debug("Included router: graph")
logger.info("All API routers registered")

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
