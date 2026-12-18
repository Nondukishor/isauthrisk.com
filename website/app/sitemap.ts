import type { MetadataRoute } from "next";
import { DOC_GUIDES } from "@/content/docs";

export default function sitemap(): MetadataRoute.Sitemap {
  const base = "https://isauthrisk.com";
  const now = new Date();
  return [
    {
      url: `${base}/`,
      lastModified: now,
      changeFrequency: "weekly",
      priority: 1,
    },
    {
      url: `${base}/docs`,
      lastModified: now,
      changeFrequency: "weekly",
      priority: 0.9,
    },
    ...DOC_GUIDES.map((g) => ({
      url: `${base}/docs/${g.slug}`,
      lastModified: now,
      changeFrequency: "monthly" as const,
      priority: 0.8,
    })),
  ];
}
