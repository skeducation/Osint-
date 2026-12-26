import { Router } from "express";

/**
 * Storage route namespace reserved by the server integration.
 * No unauthenticated file read/write/delete endpoints are exposed.
 */
export function createStorageRouter(): Router {
  const router = Router();
  router.get("/status", (_req, res) => {
    res.json({ available: false, message: "No storage provider is configured." });
  });
  return router;
}
