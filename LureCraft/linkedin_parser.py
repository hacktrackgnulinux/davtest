import argparse
import ijson
import csv
import sys

def parse_linkedin_data(data_file, company_name, output_file):
    """
    Parses a large LinkedIn JSON data file to extract employees of a specific company.

    Args:
        data_file (str): Path to the LinkedIn JSON data file.
        company_name (str): The name of the company to filter employees by.
        output_file (str): Path to the output CSV file.
    """
    print(f"[+] Starting to parse {data_file} for employees of '{company_name}'...")

    try:
        with open(data_file, 'rb') as f_in, open(output_file, 'w', newline='', encoding='utf-8') as f_out:
            writer = csv.writer(f_out)
            writer.writerow(['Name', 'Job Title', 'Company'])  # Write header

            # Assuming the JSON is a list of objects at the root
            parser = ijson.items(f_in, 'item')

            count = 0
            found = 0
            for record in parser:
                count += 1
                if count % 100000 == 0:
                    sys.stdout.write(f"\\r[+] Processed {count} records, found {found} matches...")
                    sys.stdout.flush()

                try:
                    # Adjust these keys based on the actual JSON structure
                    record_company = record.get('company', '').strip()
                    if company_name.lower() in record_company.lower():
                        name = record.get('name', 'N/A')
                        title = record.get('title', 'N/A')
                        writer.writerow([name, title, record_company])
                        found += 1
                except AttributeError:
                    # Handle cases where a record is not a dictionary
                    continue

            print(f"\\n[+] Parsing complete. Processed {count} total records.")
            print(f"[+] Found {found} employees. Results saved to {output_file}")

    except FileNotFoundError:
        print(f"[!] Error: The file {data_file} was not found.")
    except Exception as e:
        print(f"[!] An unexpected error occurred: {e}")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="LureCraft OSINT Engine: LinkedIn Data Parser")
    parser.add_argument('--data-file', required=True, help="Path to the large LinkedIn JSON data file.")
    parser.add_argument('--company', required=True, help="Name of the target company to filter by.")
    parser.add_argument('--output-file', required=True, help="Path for the resulting CSV file.")

    args = parser.parse_args()

    parse_linkedin_data(args.data_file, args.company, args.output_file)
