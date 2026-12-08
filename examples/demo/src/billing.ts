export interface Invoice {
  id: number;
  customer: string;
  amountCents: number;
  status: "paid" | "open";
}

export function formatInvoiceTotal(invoices: Invoice[]): string {
  const totalCents = invoices.reduce((sum, inv) => sum + inv.amountCents, 0);
  return `$${(totalCents / 100).toFixed(2)}`;
}
