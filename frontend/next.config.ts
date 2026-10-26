import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // The route badge covered the sidebar's "Public site" link; build and runtime errors still show.
  devIndicators: false,
  // Old routes from the first UI.
  async redirects() {
    return [
      { source: "/new", destination: "/audit/new", permanent: true },
      { source: "/targets", destination: "/audits", permanent: true },
      { source: "/targets/:id", destination: "/audits/:id", permanent: true },
    ];
  },
};

export default nextConfig;
