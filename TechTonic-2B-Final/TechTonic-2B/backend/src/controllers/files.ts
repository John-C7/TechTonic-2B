import { Request, Response } from "express";
import FileSchema from "@models/files"

export const createNewFile = async (req: Request, res: Response) => {
    try {
        const { file_name, file_id } = req.body;
        if (typeof file_name !== "string" || typeof file_id !== "string") {
            return res.status(400).json({ error: "Invalid file payload" });
        }

        const file = new FileSchema({
            file_name,
            file_id,
        });

        await file.save();
        res.status(201).json(file);
    } catch (error) {
        res.status(400).json({ error: "Error saving file record" });
    }
};

export const getAllFilesList = async (req: Request, res: Response) =>
{
    try {
        const filesList = await FileSchema.find();
        res.status(200).json(filesList);
    } catch (error) {
        res.status(400).json({ error: "Error retrieving file records" });
    }
};