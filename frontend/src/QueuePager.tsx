import Dropdown from "./Dropdown";
import Icon from "./Icon";
import type { ReactNode } from "react";

export const PAGE_SIZES = [25, 50, 100] as const;
export const DEFAULT_PAGE_SIZE: number = PAGE_SIZES[0];

const countFormat = new Intl.NumberFormat("en-US");

export function resultCount(total: number, offset: number, count: number, singular: string, plural: string, pageSize: number): string {
  const unit = total === 1 ? singular : plural;
  if (total === 0 || offset === 0 && count >= total) return `${countFormat.format(total)} ${unit}`;
  return `Page ${Math.floor(offset / pageSize) + 1} of ${Math.ceil(total / pageSize)}`;
}

export default function QueuePager({ label, count, previousDisabled, nextDisabled, onPrevious, onNext, children, className = "", singlePage = false, page, lastPage, onPage, pageSize, onPageSize }: {
  label: string; count: ReactNode; previousDisabled: boolean; nextDisabled: boolean;
  onPrevious: () => void; onNext: () => void; children?: ReactNode; className?: string; singlePage?: boolean;
  page?: number; lastPage?: number; onPage?: (page: number) => void;
  pageSize?: number; onPageSize?: (size: number) => void;
}) {
  return <div className={`pager workqueue-pager ${className}`} aria-label={label} role="group">
    {pageSize !== undefined && onPageSize && <label>Per page <Dropdown label="Per page"
      value={pageSize} onValueChange={(value) => {
        const size = PAGE_SIZES.find(option => String(option) === value);
        if (size !== undefined && size !== pageSize) onPageSize(size);
      }}>
      {PAGE_SIZES.map(size => <option value={size} key={size}>{size}</option>)}
    </Dropdown></label>}
    {children}
    <div className="workqueue-page-navigation">
      {!singlePage && page !== undefined && lastPage !== undefined && lastPage > 1 && onPage
        ? <label className="workqueue-page-position">Page <select aria-label="Page number" value={page} onChange={(event) => onPage(Number(event.target.value))}>
          {Array.from({ length: lastPage }, (_, index) => <option key={index + 1} value={index + 1}>{index + 1}</option>)}
        </select> of {lastPage}</label> : <span className="workqueue-page-position">{count}</span>}
      {!singlePage && <button type="button" aria-label="Previous" title="Previous page" disabled={previousDisabled} onClick={onPrevious}>
        <Icon name="previous" />
      </button>}
      {!singlePage && <button type="button" aria-label="Next" title="Next page" disabled={nextDisabled} onClick={onNext}>
        <Icon name="next" />
      </button>}
    </div>
  </div>;
}
