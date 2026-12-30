module.exports = [{
  languageOptions: {
    ecmaVersion: "latest",
    sourceType: "module",
    globals: {
      require: "readonly", module: "readonly", exports: "readonly", process: "readonly",
      console: "readonly", window: "readonly", document: "readonly", $: "readonly", jQuery: "readonly",
    },
  },
  rules: { "no-undef": "error", "no-unused-vars": "warn" },
}];
