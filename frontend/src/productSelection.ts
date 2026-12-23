export type ProductOption = { vendor: string; product: string };

export function productKey({ vendor, product }: ProductOption) {
  return JSON.stringify([vendor, product]);
}

export function appendSoftwareParams(params: URLSearchParams, options: ProductOption[]) {
  for (const key of options.map(productKey).sort()) params.append("software", key);
}
