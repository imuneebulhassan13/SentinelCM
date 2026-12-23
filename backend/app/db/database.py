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


async def close_mongo_connection():
    global client

    if client:
        client.close()
        logger.info("MongoDB Connection Closed")


def get_database():
    return database