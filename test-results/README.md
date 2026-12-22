# Test results

Store generated analysis bundles and test-result ZIPs for the Bedrock builds here.

## Naming

Use a version/build-specific name, for example:

`mcpe-1.21.111.1-2026-12-22.zip`

Keep the matching manifest and notes with each result where practical. Include the APK version, ABI, `libminecraftpe.so` SHA-256, bundle schema version, and generation date in the manifest or accompanying notes.

## Large files

GitHub's regular Git file limit is 100 MB. For bundles larger than that, use Git LFS (if enabled and available for this repository) or attach the ZIP to a GitHub Release instead of committing it as a normal Git object. Do not split or silently modify a bundle just to fit the limit.
