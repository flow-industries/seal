import {
  type ContainerBase,
  type ContainerContext,
  encryptContainerBase,
  encryptContainerJournal,
  type JsonValue,
} from "../src/crypto/container.ts";

/** A base sealed for a host that takes every chunk the first time. */
export async function sealedBase(
  key: Uint8Array,
  context: ContainerContext,
  plaintext: Uint8Array,
): Promise<{ base: ContainerBase; chunks: Uint8Array[] }> {
  const chunks: Uint8Array[] = [];
  const base = await encryptContainerBase(
    key,
    context,
    plaintext,
    async (seal) => {
      const sealed = await seal();
      chunks.push(sealed.bytes);
      return sealed;
    },
  );
  return { base, chunks };
}
/** The smallest container: everything in the journal, over an empty base. */
export async function sealedContainer(
  key: Uint8Array,
  context: ContainerContext,
  plaintext: Uint8Array,
  metadata: JsonValue = null,
  entries = 0,
) {
  const { base } = await sealedBase(key, context, new Uint8Array());
  return encryptContainerJournal(
    key,
    context,
    base,
    { plaintext, entries, compactAt: 1024 },
    metadata,
  );
}
