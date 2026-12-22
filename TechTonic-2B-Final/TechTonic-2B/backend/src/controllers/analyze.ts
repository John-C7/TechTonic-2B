import { Request, Response } from "express";
import mongoose from "mongoose";
import AnalyzeSchema from "@models/analyze";
import { mappings } from "@controllers/mappings";

const getPluginResults = (plugin: string): unknown[] => {
    if (Object.prototype.hasOwnProperty.call(mappings, plugin)) {
        return (mappings as Record<string, unknown[]>)[plugin] ?? [];
    }
    return [];
};

export const createNewAnalyze = async (req: Request, res: Response) => {
    try {
        const { fileId, plugin } = req.body;
        if (typeof fileId !== "string" || typeof plugin !== "string" || !Object.prototype.hasOwnProperty.call(mappings, plugin)) {
            return res.status(400).json({ error: "Invalid fileId or plugin" });
        }

        const data = new AnalyzeSchema({
            fileId,
            plugin,
            status: "completed",
            results: getPluginResults(plugin),
        });

        await data.save();

        res.status(201).json({
            status: data.status,
            analysisId: data._id,
        });
    } catch (error) {
        res.status(400).json({ error: "Unable to create analysis" });
    }
};

export const getAnalysisResult = async (req: Request, res: Response) => {
    try {
        const { analysisId } = req.params;
        if (!mongoose.isValidObjectId(analysisId)) {
            return res.status(400).json({ error: "Invalid analysisId" });
        }

        const analysisResult = await AnalyzeSchema.findById(analysisId) as any;

        if (!analysisResult) {
            return res.status(404).json({ error: "Analysis result not found" });
        }

        if (analysisResult.status === "in_progress") {
            analysisResult.status = "completed";
            analysisResult.results = getPluginResults(String(analysisResult.plugin));
            await analysisResult.save();
        }

        res.status(200).json(analysisResult);
    } catch (error) {
        res.status(400).json({ error: "Unable to fetch analysis result" });
    }
};

export const getAllAnalysisResult = async (req: Request, res: Response) => {
    try {
        const analysisResult = await AnalyzeSchema.find({}, { results: 0 });
        res.status(200).json(analysisResult);
    } catch (error) {
        res.status(400).json({ error: "Unable to fetch analysis results" });
    }
};