import os
from motor.motor_asyncio import AsyncIOMotorClient
from app.core.config import settings
from app.core.logger import logger

client = None
database = None

# Read MONGO_URL from environment variable (Docker compose passes mongodb://mongodb:27017), fallback to settings or localhost for local run
MONGO_URL = os.getenv("MONGO_URL", getattr(settings, "MONGO_URL", "mongodb://localhost:27017"))

async def connect_to_mongo():
    global client, database

    # Uses dynamic MONGO_URL variable instead of hardcoded localhost settings
    client = AsyncIOMotorClient(MONGO_URL)
    database = client[settings.DATABASE_NAME]

    logger.info(f"Connected to MongoDB at {MONGO_URL}")

    try:
        logs_col = database["logs"]
        await logs_col.create_index([("timestamp", -1)])
        await logs_col.create_index([("level", 1), ("timestamp", -1)])
        await logs_col.create_index([("agent_id", 1), ("timestamp", -1)])
        cd_col = database["custom_dashboards"]
        await cd_col.create_index([("visibility", 1), ("created_by", 1), ("updated_at", -1)])
    except Exception as idx_err:
        logger.warning(f"MongoDB index setup skipped: {idx_err}")


async def close_mongo_connection():
    global client

    if client:
        client.close()
        logger.info("MongoDB Connection Closed")


def get_database():
    return database