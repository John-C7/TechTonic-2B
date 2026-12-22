import express from "express";
import { celebrate, Joi, Segments } from "celebrate";
import { cmdExecutor } from "@controllers/cmd";
import { createNewAnalyze, getAllAnalysisResult, getAnalysisResult } from "@controllers/analyze";
import { getAllFilesList, createNewFile } from "@controllers/files";
import { mappings } from "@controllers/mappings";

const router = express.Router();
const allowedPlugins = Object.keys(mappings);

router.post("/get-result", cmdExecutor);

router.post(
    "/memory-dump",
    celebrate({
        [Segments.BODY]: Joi.object({
            file_name: Joi.string().trim().min(1).max(255).required(),
            file_id: Joi.string().trim().min(1).max(128).required(),
        }),
    }),
    createNewFile
);
router.get("/memory-dump", getAllFilesList);

router.post(
    "/analyze",
    celebrate({
        [Segments.BODY]: Joi.object({
            fileId: Joi.string().trim().min(1).max(128).required(),
            plugin: Joi.string().valid(...allowedPlugins).required(),
        }),
    }),
    createNewAnalyze
);
router.get(
    "/analysis/:analysisId/result",
    celebrate({
        [Segments.PARAMS]: Joi.object({
            analysisId: Joi.string().hex().length(24).required(),
        }),
    }),
    getAnalysisResult
);

router.get("/analysis", getAllAnalysisResult);

export default router;