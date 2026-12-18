import type { MetadataRoute } from "next";

export default function robots(): MetadataRoute.Robots {
  return {
    rules: {
      userAgent: "*",
      allow: "/",
      disallow: ["/cms/wp-admin/"],
    },
    sitemap: "https://isauthrisk.com/sitemap.xml",
  };
}
