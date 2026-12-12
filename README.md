# Atlas Interiors: front end

A one-page, no-build front end for searching interior design projects and home furnishings.

```
interior-atlas/
├── index.html        Page structure
├── css/styles.css    Design tokens and layout
└── js/
    ├── data.js       Sample catalogue (12 projects, 12 furnishings)
    └── app.js        Search, filters, detail dialog, enquiry form
```

## Run
Open `index.html` in a browser, or serve the folder: `python3 -m http.server 8000`.

## Connect a back end
- Catalogue: replace `CATALOGUE` in `js/data.js` with a `fetch("/api/catalogue")` result, then call `render()`.
- Enquiries: send the form values to your API in the submit handler in `js/app.js`.
