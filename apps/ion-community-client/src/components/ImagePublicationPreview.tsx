import { FileImage, Image as ImageIcon, ShieldCheck } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { formatImageByteLength } from "../domain/imagePublicationOperations";
import type {
  LocalAuthorshipQueueEntry,
  LocalImageMediaEntry,
  PreparedImageManifestPublication,
  PreparedImageTextPublication,
} from "../domain/types";
import { StatusBadge } from "./StatusBadge";

type PreparedImage = PreparedImageManifestPublication | PreparedImageTextPublication;

function previewBlobUrl(base64: string): string | null {
  try {
    const decoded = atob(base64);
    const bytes = new Uint8Array(decoded.length);
    for (let index = 0; index < decoded.length; index += 1) {
      bytes[index] = decoded.charCodeAt(index);
    }
    return URL.createObjectURL(new Blob([bytes], { type: "image/png" }));
  } catch {
    return null;
  }
}

interface ImagePublicationPreviewProps {
  image: PreparedImage;
  stage: "manifest" | "text";
}

export function ImagePublicationPreview({ image, stage }: ImagePublicationPreviewProps) {
  const [src, setSrc] = useState<string | null>(null);

  useEffect(() => {
    const next = previewBlobUrl(image.previewPngBase64);
    setSrc(next);
    return () => {
      if (next) URL.revokeObjectURL(next);
    };
  }, [image.previewPngBase64]);

  return (
    <section class="image-review-stage" aria-labelledby="image-review-stage-title">
      <div class="image-review-stage__heading">
        <span class="composer-mark" aria-hidden="true"><ImageIcon size={24} /></span>
        <div>
          <span class="eyebrow">One static image · step {stage === "manifest" ? "1 of 2" : "2 of 2"}</span>
          <h2 id="image-review-stage-title">
            {stage === "manifest" ? "Review the image manifest" : "Review the text that references it"}
          </h2>
          <p>
            {stage === "manifest"
              ? "This device decoded and re-encoded the chosen file as the exact PNG below. The source file itself is not signed."
              : "The manifest is now signed locally. This second review binds the exact public text to that manifest EventId."}
          </p>
        </div>
        <StatusBadge tone="warning">Nothing sent</StatusBadge>
      </div>

      <div class="image-review-stage__body">
        <figure class="sanitized-image-preview">
          {src ? (
            <img
              src={src}
              alt={image.altText}
              width={image.width}
              height={image.height}
            />
          ) : (
            <div class="sanitized-image-preview__unavailable" role="img" aria-label={image.altText}>
              <FileImage size={30} aria-hidden="true" />
              <span>Sanitized preview unavailable</span>
            </div>
          )}
          <figcaption>
            <ShieldCheck size={16} aria-hidden="true" />
            Sanitized PNG preview from native memory
          </figcaption>
        </figure>

        <div class="image-review-facts">
          <dl>
            <div><dt>Media type</dt><dd><code>{image.mediaType}</code></dd></div>
            <div><dt>Dimensions</dt><dd>{image.width.toLocaleString()} × {image.height.toLocaleString()} px</dd></div>
            <div><dt>Exact PNG bytes</dt><dd>{formatImageByteLength(image.byteLength)} · {image.byteLength.toLocaleString()} bytes</dd></div>
            <div><dt>SHA-256</dt><dd><code>{image.sha256}</code></dd></div>
            {"imageManifestId" in image ? (
              <div><dt>Manifest EventId</dt><dd><code>{image.imageManifestId}</code></dd></div>
            ) : null}
          </dl>
          <div class="image-alt-disclosure">
            <span>Public image description</span>
            <p>{image.altText}</p>
          </div>
        </div>
      </div>
    </section>
  );
}

interface LocalImagePublicationCardProps {
  mediaEntry: LocalImageMediaEntry;
  queueEntry: LocalAuthorshipQueueEntry;
}

export function LocalImagePublicationCard({ mediaEntry, queueEntry }: LocalImagePublicationCardProps) {
  const headingId = `image-local-result-${queueEntry.eventId}`;
  return (
    <article class="image-local-result" aria-labelledby={headingId}>
      <div class="image-local-result__heading">
        <div>
          <span class="eyebrow">Three separate local objects</span>
          <h3 id={headingId}>Image post held on this device</h3>
        </div>
        <StatusBadge tone="informational">Held locally</StatusBadge>
      </div>

      <div class="image-object-state-list">
        <div>
          <span class="image-object-state-list__index">01</span>
          <div><strong>Exact PNG blob</strong><small>Held in authenticated local media custody</small></div>
          <code>{mediaEntry.blob.sha256}</code>
        </div>
        <div>
          <span class="image-object-state-list__index">02</span>
          <div><strong>Image manifest event</strong><small>Signed and reconstructed locally</small></div>
          <code>{mediaEntry.manifestEventId}</code>
        </div>
        <div>
          <span class="image-object-state-list__index">03</span>
          <div><strong>Text event</strong><small>Held in the provider-independent local queue</small></div>
          <code>{queueEntry.eventId}</code>
        </div>
      </div>

      <dl class="image-local-result__facts">
        <div><dt>Record key</dt><dd><code>{mediaEntry.recordKey}</code></dd></div>
        <div><dt>Image</dt><dd>{mediaEntry.blob.width.toLocaleString()} × {mediaEntry.blob.height.toLocaleString()} px · {formatImageByteLength(mediaEntry.blob.byteLength)}</dd></div>
        <div><dt>Public description</dt><dd>{mediaEntry.altText}</dd></div>
        <div><dt>Local media store</dt><dd>{mediaEntry.mediaStoreLabel}</dd></div>
      </dl>
    </article>
  );
}
