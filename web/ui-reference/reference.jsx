import React, {useRef, useState} from 'react';
import {createRoot} from 'react-dom/client';
import {
  Column, DataTable, FilterableMultiSelect, Grid, InlineNotification, Link,
  Modal, Stack, Table, TableBatchAction, TableBatchActions, TableBody,
  TableCell, TableContainer, TableHead, TableHeader, TableRow, TableSelectAll,
  TableSelectRow, TableToolbar, TableToolbarContent, TableToolbarSearch, TextInput,
} from '@carbon/react';
import './reference.scss';

const devices = [
  {id: 'lab-01', hostname: 'north-edge-01.example.test', vendor: 'Fortinet', status: 'Open'},
  {id: 'lab-02', hostname: 'north-edge-02.example.test', vendor: 'Fortinet', status: 'Open'},
  {id: 'lab-03', hostname: 'south-core-01.example.test', vendor: 'Cisco', status: 'Open'},
];
const vendors = ['Cisco', 'Fortinet'];
const headers = [
  {key: 'hostname', header: 'Hostname'},
  {key: 'vendor', header: 'Vendor'},
  {key: 'status', header: 'Status'},
];

function ReferenceTable({rows, onApply}) {
  const [dialog, setDialog] = useState(null);
  const [search, setSearch] = useState('');
  const [note, setNote] = useState('');
  const launcher = useRef(null);

  function openDialog(selectedRows) {
    setNote('');
    setDialog({ids: selectedRows.map(({id}) => id)});
  }

  const visibleRows = rows.filter(({hostname}) => hostname.includes(search.trim().toLowerCase()));

  return <>
    <DataTable rows={visibleRows} headers={headers} isSortable size="lg">
      {({rows: renderedRows, headers: renderedHeaders, selectedRows, getHeaderProps,
        getSelectionProps, getBatchActionProps, getRowProps, getTableProps,
        getTableContainerProps}) => {
        const {onCancel, ...batchProps} = getBatchActionProps();
        return <TableContainer {...getTableContainerProps()} title="Devices"
          description="Synthetic inventory. Changes reset on reload.">
          <TableToolbar>
            <TableBatchActions {...batchProps} onCancel={onCancel}>
              <TableBatchAction ref={launcher} renderIcon={null} tabIndex={batchProps.shouldShowBatchActions ? 0 : -1}
                onClick={() => openDialog(selectedRows)}>Mark reviewed</TableBatchAction>
            </TableBatchActions>
            <TableToolbarContent>
              <TableToolbarSearch labelText="Search by hostname" placeholder="Search by hostname"
                persistent disabled={batchProps.shouldShowBatchActions}
                onChange={(_, value) => setSearch(value)} onClear={() => setSearch('')} />
            </TableToolbarContent>
          </TableToolbar>
          <Table {...getTableProps()} aria-label="Devices">
            <TableHead>
              <TableRow>
                <TableSelectAll {...getSelectionProps()} disabled={!visibleRows.length} aria-label="Select all visible devices" />
                {renderedHeaders.map((header) => {
                  const {key, ...props} = getHeaderProps({header});
                  return <TableHeader key={key} {...props}>{header.header}</TableHeader>;
                })}
              </TableRow>
            </TableHead>
            <TableBody>
              {renderedRows.map((row) => {
                const {key, ...props} = getRowProps({row});
                const name = row.cells.find(({info}) => info.header === 'hostname').value;
                return <TableRow key={key} {...props}>
                  <TableSelectRow {...getSelectionProps({row})} aria-label={`Select ${name}`} />
                  {row.cells.map((cell) => <TableCell key={cell.id}>{cell.value}</TableCell>)}
                </TableRow>;
              })}
            </TableBody>
          </Table>
        </TableContainer>;
      }}
    </DataTable>
    <Modal open={Boolean(dialog)} launcherButtonRef={launcher}
      modalHeading={dialog ? `Mark ${dialog.ids.length} devices reviewed?` : 'Mark devices reviewed'}
      primaryButtonText="Mark reviewed" secondaryButtonText="Cancel"
      primaryButtonDisabled={!note.trim()} onRequestClose={() => setDialog(null)}
      onRequestSubmit={() => {
        if (!dialog || !note.trim()) return;
        onApply(dialog.ids);
        setDialog(null);
      }}>
      <TextInput id="review-note" labelText="Review note" required data-modal-primary-focus
        value={note} onChange={(event) => setNote(event.target.value)} />
    </Modal>
  </>;
}

function Reference() {
  const [rows, setRows] = useState(devices);
  const [filteredVendors, setFilteredVendors] = useState([]);
  const [result, setResult] = useState('');
  const [tableRevision, setTableRevision] = useState(0);
  const filterArea = useRef(null);
  const filterKey = [...filteredVendors].sort().join('/');
  const visible = rows.filter(({vendor}) => !filteredVendors.length || filteredVendors.includes(vendor));

  function apply(ids) {
    setRows((current) => current.map((row) => ids.includes(row.id) ? {...row, status: 'Reviewed'} : row));
    setResult(ids.length === 1 ? '1 device marked reviewed' : `${ids.length} devices marked reviewed`);
    setTableRevision((value) => value + 1);
    // The launcher disappears when selection clears. Move focus to the persistent filter.
    requestAnimationFrame(() => filterArea.current?.querySelector('[role=combobox]')?.focus());
  }

  return <Grid as="main" className="reference-page">
    <Column sm={4} md={8} lg={16}>
      <Stack gap={5}>
        <h1>Beacon / Carbon UI reference</h1>
        <p>Local examples only. No account, API or customer data.</p>
        <Link href="https://www.carbondesignsystem.com/building-blocks/core/components/data-table/guidelines">
          Carbon data table and batch actions
        </Link>
        <Link href="https://www.carbondesignsystem.com/building-blocks/core/patterns/filtering">
          Carbon filtering
        </Link>
        <Link href="https://www.carbondesignsystem.com/building-blocks/core/components/modal/guidelines">
          Carbon modal
        </Link>
      </Stack>
    </Column>
    <Column sm={4} md={4} lg={4}>
      <div ref={filterArea}>
        <FilterableMultiSelect id="vendor-filter" items={vendors} titleText="Filter by vendor"
          placeholder="Search vendors" onChange={({selectedItems}) => setFilteredVendors(selectedItems)} />
      </div>
    </Column>
    <Column sm={4} md={8} lg={16}>
      <Stack gap={5}>
        {result && <InlineNotification kind="success" title={result} lowContrast hideCloseButton />}
        <ReferenceTable key={`${filterKey}/${tableRevision}`} rows={visible} onApply={apply} />
      </Stack>
    </Column>
  </Grid>;
}

createRoot(document.getElementById('root')).render(<Reference />);
