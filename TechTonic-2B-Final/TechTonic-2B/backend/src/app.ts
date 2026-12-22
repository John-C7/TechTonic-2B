import cors from "cors";
import dotenv from "dotenv";
import helmet from "helmet";
import connectDB from "@/db";
import routes from "@routes";
import express from "express";
import { errors } from "celebrate";
import rateLimit from "express-rate-limit";
import errorHandler from "@middleware/errorHandler";

dotenv.config();

(async function () {
    await connectDB();

    const app = express();
    app.disable("x-powered-by");

    const allowedOrigins = process.env["CORS_ORIGIN"]
        ?.split(",")
        .map((origin) => origin.trim())
        .filter(Boolean);

    app.use(cors({
        origin: allowedOrigins && allowedOrigins.length > 0 ? allowedOrigins : false,
    }));

    app.use(helmet());
    app.use(express.json({ limit: "1mb" }));

    /* Rate Limiting (applied before routes) */
    const limiter = rateLimit({
        windowMs: 15 * 60 * 1000, // 15 minutes
        max: 100, // limit each IP to 100 requests per windowMs
    });

    app.use(limiter);
    app.use(routes);

    /* Global error handler for Celebrate validation errors */
    app.use(errors());

    /* Error handling middleware */
    app.use(errorHandler);

    const port = Number(process.env["PORT"]) || 3000;
    app.listen(port, () => {
        console.debug(`Server is running on http://localhost:${port}`);
    });
}());
