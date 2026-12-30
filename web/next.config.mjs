export default process.env.RESTRICTED_EXPORT === "1" ? {
  output: "export",
  poweredByHeader: false
} : {
  poweredByHeader: false,
  async headers() {
    return [{source:"/:path*", headers:[
      {key:"X-Content-Type-Options", value:"nosniff"},
      {key:"Referrer-Policy", value:"no-referrer"},
      {key:"Permissions-Policy", value:"camera=(), microphone=(), geolocation=()"},
      {key:"Content-Security-Policy", value:"frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; connect-src 'self'; worker-src 'self' blob:"}
    ]}];
  },
  async rewrites() {
    return [{source:"/api/check",destination:"http://127.0.0.1:8000/api/check"}];
  }
};
