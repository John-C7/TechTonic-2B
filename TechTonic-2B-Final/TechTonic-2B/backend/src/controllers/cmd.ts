import { Request, Response } from "express";
import { spawn } from "child_process";
import path from "path";

export const cmdExecutor = async (req: Request, res: Response) => {
    const volatilityDir = process.env["VOLATILITY_DIR"];
    const memoryDumpPath = process.env["MEMORY_DUMP_PATH"];
    if (!volatilityDir || !memoryDumpPath) {
        return res.status(503).json({ error: "Volatility execution is not configured" });
    }

    const volScript = path.resolve(volatilityDir, "vol.py");
    const childProcess = spawn(
        "python3",
        [volScript, "-f", path.resolve(memoryDumpPath), "windows.pstree.PsTree"],
        {
            cwd: path.resolve(volatilityDir),
            shell: false,
            stdio: ["ignore", "pipe", "pipe"],
        }
    );

    res.on("close", () => {
        if (!res.writableEnded && !childProcess.killed) {
            childProcess.kill();
        }
    });

    childProcess.stdout.pipe(res, { end: false });
    childProcess.stderr.pipe(res, { end: false });

    childProcess.on("error", () => {
        if (!res.headersSent) {
            res.status(500).json({ error: "Failed to start analysis process" });
        } else if (!res.writableEnded) {
            res.end();
        }
    });

    childProcess.on("close", (code: number | null) => {
        console.log(`Child process exited with code ${code}`);
        if (!res.writableEnded) {
            res.end();
        }
    });
};