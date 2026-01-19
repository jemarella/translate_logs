import pandas as pd
import re
from datetime import datetime, timedelta, date, time
import os
import glob
import logging
from logging.handlers import RotatingFileHandler
import json

def setup_logger(log_file):
    """Sets up a logger with a file handler and a rotating file handler.

    Args:
        log_file: The path to the log file.
    """

    logger = logging.getLogger(__name__)
    logger.setLevel(logging.INFO)

    # Create a formatter
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

    # Create a file handler
    file_handler = logging.FileHandler(log_file, mode='a')
    file_handler.setFormatter(formatter)

    # Create a rotating file handler
    rotating_file_handler = RotatingFileHandler(log_file, maxBytes=3 * 1024 * 1024, backupCount=5,mode='a')
    rotating_file_handler.setFormatter(formatter)

    # Add handlers to the logger
    #logger.addHandler(file_handler)  We prefer rotating format
    logger.addHandler(rotating_file_handler)

    return logger

def line_to_date (sline,str_start,str_end,str_year,len_zone):
    # It is necessary to create a new column with a date varaible type, the line has many assumptions
    # both files Audit and Security from SMGR have the same structure in the log file, so we create this little function 
    smilli = ''
    if str_start in sline: #We validate if line has a valid date, it could be and empty file with only "No Changes"
        pos0 = sline.find(str_end) + 1
        pos1 = sline.find(str_start) - 1
        pos2 = sline.rfind(str_year) + len_zone
        sdate = sline[pos0:pos1]
        syear = sline[pos2:pos2 + 4]
        smilli = sline[pos2+5:pos2+8]
        fdate = pd.to_datetime(sdate + " " + syear, format='%b %d %H:%M:%S %Y')
    else:
        fdate = None # datetime.now() - timedelta (hours=24) 
   
    return fdate, smilli


def parse_log_entry(entry,init_date):
    # Extract timestamp
    # this routine will transform line in date; you need to take a look to a line from log to understand delimiters used

    word_server = "att31dc53smgrpri"
    timestamp_date, smilli = line_to_date (entry,word_server,'>',']:',10)  

    if timestamp_date == None:
        return None
    
    if init_date != None:
        if timestamp_date < init_date: #If we have a valid init_Date, we use it to process only newer events than init_date
            return None
    
    # Extract event type and details
    event_match = re.search(r'(UCMLO_SEC_0003|UCMLO_SEC_0004|UCMPD0001F|UCMPD0002F).*?(LoginId|User):\s*([^,]+)', entry)

    if not event_match: 
        event_match = re.search(r'(UCMPD0001F).*?User\s*([^,:]+)', entry) #New pattern, first time seeing it on June 13
        if not event_match:
            return None
    
    # Extract IP address if available
    ip_match = re.search(r'ClientHost:\s*([\d.]+)|ipAddress:([\d.]+)', entry)
    ip_address = ip_match.group(1) if ip_match and ip_match.group(1) else ip_match.group(2) if ip_match else ''
    
    findex = entry.find("UCMPD0001F")
    if findex != -1:
        event_detail = entry[findex + len("UCMPD0001F"):].strip()
    else:
        event_detail = 'unknown'

    log_time = timestamp_date

    event_code = event_match.group(1)
    
    username = ''

    if len(event_match.groups()) >= 3 and event_match.group(3) is not None:
        username = event_match.group(3).strip()
    elif len(event_match.groups()) >= 2 and event_match.group(2) is not None:
        # If group(3) doesn't exist or is None, try group(2)
        username = event_match.group(2).strip()

    if 'sysadmin_ams' in username: #even when we haven't seen this behavior in quautumSecurity but in quantumAudit we are going to validate
        return None      

    # Determine event type
    if event_code == 'UCMLO_SEC_0003':
        event_type = 'LogIn'
    elif event_code == 'UCMLO_SEC_0004':
        event_type = 'LogOut'
    elif 'password reset successfully' in entry:
        event_type = 'Password Reset'
    elif 'locked out' in entry:
        event_type = 'Account Locked'
    else:
        event_type = 'Unknown'
    
    return {
        'timestamp': log_time,
        'username': username,
        'event_type': event_type,
        'ip_address': ip_address,
        'event_detail':event_detail,
        'logged_in':'',
        'task':'',
        'milli':smilli 
    }

def parse2_entry(entry,init_date):  #this routine reads lines from quantumAudit.log , the other parse_log_entry above is for processing quantumSecutiry.log lines

    # Extract timestamp
    # this routine will transform line in date; you need to take a look to a line from log to understand delimiters used

    word_server = "att31dc53smgrpri"
    timestamp_date, smilli = line_to_date (entry,word_server,'>',']:',10)  

    if timestamp_date == None:
        return None
    
    if init_date != None:
        if timestamp_date < init_date: #If we have a valid init_Date, we use it to process only newer events than init_date
            return None
        
    # Extract event type and details
    event_match = 'NotValid'
    if entry.find('Enable') != -1:
        event_match = 'Enable'
        idx_user = entry.find ('Enable') 
    elif entry.find('Disable') != -1:
        event_match = 'Disable' 
        idx_user = entry.find('Disable')
    else:
        return None
    username = entry[entry.find('User -') + 7:idx_user - 1]

    log_time = timestamp_date

    logged_in = entry[entry.find('LoginId:') + 9:entry.find(',ClientHost')]
    task_id = entry[1:entry.find('>')]

    return {
        'timestamp': log_time,
        'username': username,
        'event_type': event_match,
        'ip_address': '',
        'event_detail':entry,
        'logged_in':logged_in,
        'task':task_id,
        'milli':smilli
    }


def process_logs_from_file(file_path,finit_date):
    parsed_entries = []
    
    with open(file_path, 'r') as file:
        for line in file:
            if not line.strip():
                continue
            
            parsed = parse_log_entry(line,finit_date)
            if parsed:
                parsed_entries.append(parsed)
    
    # Sort entries by timestamp
    parsed_entries.sort(key=lambda x: x['timestamp'],reverse=False) #let's find who was logged in
    logged_user = ''
    for entry in parsed_entries:
        if entry['event_type'] == 'LogIn':
           logged_user =  entry['username']
        entry['logged_in'] = logged_user

    parsed_entries.sort(key=lambda x: x['timestamp'],reverse=True) #let's sort again for dsiplaying desceinding

    # Remove consecutive duplicates
    unique_entries = []
    last_entry = None
    for entry in parsed_entries:
        #if not last_entry or any(
        #    entry[k] != last_entry[k] 
        #    for k in ['username', 'event_type', 'ip_address']
        #):
            unique_entries.append(entry)
        #    last_entry = entry
    
    return unique_entries

def process2(file_path,finit_date):
    parsed_entries = []
    
    with open(file_path, 'r') as file:
        for line in file:
            if not line.strip():
                continue
            
            parsed = parse2_entry(line,finit_date)
            if parsed:
                parsed_entries.append(parsed)

    parsed_entries.sort(key=lambda x: x['timestamp'],reverse=True) #let's sort for dsiplaying desceinding

    # Remove consecutive duplicates
    unique_entries = []
    last_entry = None
    for entry in parsed_entries:
        #if not last_entry or any(
        #    entry[k] != last_entry[k] 
        #    for k in ['username', 'event_type', 'ip_address']
        #):
            unique_entries.append(entry)
        #    last_entry = entry
    
    return unique_entries


def format_output(parsed_entries,look_for_event):
    output_lines = []
    logged_user = ''
    for entry in parsed_entries:
        # Format timestamp to match output example
        timestamp_str = entry['timestamp'].strftime('%Y-%m-%d %H:%M:%S') + ',' + entry['milli']
        
        # Extract username part before @ if present
        if '@' in entry['username']:
            username = entry['username'].split('@')[0]

        # Format username (capitalizing 'admin' to match example)
        username = 'Administrador' if entry['username'].lower() == 'admin' else entry['username']
        username_part = f"Usuario {username}"
        
        if look_for_event == 'logentry' : #look for login and logout event only
            if entry['event_type'] != 'LogIn' and entry['event_type'] != 'LogOut':
                continue
        else: # discard login and logout
            #if entry['event_type'] == 'LogIn': This is done, in previous routine now.
            #    logged_user = entry['username'] #Save user logged at this point to use assume is the user who does the change
            if entry['event_type'] == 'LogIn' or entry['event_type'] == 'LogOut':
                continue

        # Format event type (translated to Spanish)
        event_translation = {
            'LogIn': 'Evento LogIn',
            'LogOut': 'Evento LogOut',
            'Password Reset': 'Evento Password Reset',
            'Account Locked': 'Evento Cuenta Bloqueada'
        }
        event_part = event_translation.get(entry['event_type'], f"Evento {entry['event_type']}")
        
        # Format IP part
        ip_part = f"IP {entry['ip_address']}" if entry['ip_address'] else 'IP desconocida'
        
        # Combine all parts
        if look_for_event == 'logentry' : #look for login and logout event only
            output_line = f"{timestamp_str}|{username_part}| {event_part}|{ip_part}"
        else:
            ip_part = f"{entry['ip_address']}" if entry['ip_address'] else 'desconocida'
            #output_line = f"{timestamp_str}|User: {username}|{entry['event_detail']}|{ip_part}|LoginId: {logged_user}"
            output_line = f"{timestamp_str}|User: {username}|{entry['event_detail']}|{ip_part}|LoginId: {entry['logged_in']}"

        output_lines.append({'timestamp': entry['timestamp'], 
                             'audit':False,
                            'output_line': output_line})
    
    return output_lines

def format_aud_output(parsed_entries):
    output_lines = []
    logged_user = ''
    for entry in parsed_entries:
        # Format timestamp to match output example
        timestamp_str = entry['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
        
        # Format username (capitalizing 'admin' to match example)
        username = entry['username']
        username_part = f"user {username}" if '@' not in username else username.split('@')[0]
        loginid_part = f"LoginId: {entry['logged_in']}"
        
        debugline = "DEBUG [com.nortel.ems.mgmt.quantum.securityAdminWeb.AbstractUserDetailController]"
        taskline = f"default (task-{entry['task']})"
        event_translation = 'None'
        if entry['event_type'] == "Enable":
            event_translation = 'enabled'
        elif entry['event_type'] == "Disable":
            event_translation = 'disabling'

        event_part = f"{entry['task']} {debugline} {taskline} {event_translation}"
        
        output_line = f"{timestamp_str},000 {event_part} {username_part} {loginid_part}"
        
        output_lines.append({'timestamp': entry['timestamp'], 
                             'audit':True,
                            'output_line': output_line})
    
    return output_lines

def get_previous_content (file_name,process_audit,logger):
    previous_content = []

    logger.info(f"Looking previous file {file_name}")
    if os.path.exists(file_name):
        logger.info("Reading previous lines ")
        with open(file_name, 'r', encoding='utf-8') as f:
            previous_content = f.readlines()
        logger.info(f"Total previous lines {len(previous_content)} ")

        if len (previous_content) != 0:
            last_line = previous_content[0] #get the latest event in previous iteraction and add 1 second            
            finit_date_str = last_line.split(',')[0]

        else:
            logger.info(f"There's no data, file is blank {file_name} ")
            finit_date_str = ''  #There's no data 
        try:
            #finit_date = datetime.strptime(finit_date_str,'%Y-%m-%d %H:%M:%S.%f')  #New format a comma to separte millisendons, due to split above no necessary 
            finit_date = datetime.strptime(finit_date_str,'%Y-%m-%d %H:%M:%S')
            finit_date = finit_date + timedelta (seconds=1)
            logger.info(f"Setting date to {finit_date} ")
        except (ValueError, IndexError, AttributeError):
            logger.info(f"Setting date to None {finit_date_str} ")
            finit_date = None # datetime.now() - timedelta (hours=24)
    else:
        finit_date = None

    return previous_content, finit_date    


#We need to read lines created by previous crontab/process where Audit2.log was created, 
#so Audit.log wii mex both result in just one file, results for both process will be on Audit.log
def get_content_audit2 (file_name,file_prev_name,logger):  

    output_lines =[]
    previous_content = []

    logger.info(f"Looking Prev Audit2 file {file_prev_name}")  #First get the latest line from previous day
    if os.path.exists(file_prev_name):
        logger.info("Reading Prev Audit2 lines ")
        with open(file_prev_name, 'r', encoding='utf-8') as f:
            previous_content = f.readlines()   
        
    if previous_content:
        init_date_str = previous_content[len(previous_content) - 1][:19]   
        try:
            init_date = datetime.strptime(init_date_str, '%Y-%m-%d %H:%M:%S')
        except: #We got an error when trying to transform date str to date object
            init_date = datetime.combine(date.today(), time.min) # whi will set to today date and 00:00:00 minutes
    else:
        init_date = datetime.combine(date.today(), time.min) # whi will set to today date and 00:00:00 minutes

    previous_content = []
    logger.info(f"Looking Audit2 file {file_name}")  #Since we read the previous file now we know the init_dat to compare and look only for more recent lines
    if os.path.exists(file_name):
        logger.info("Reading Audit2 lines ")
        with open(file_name, 'r', encoding='utf-8') as f:
            previous_content = f.readlines()
        logger.info(f"Total Audit2 lines {len(previous_content)} , using Init Date as {init_date}")
        
        for each_line in previous_content:     
            date_str = each_line[:19]
            # Convert to datetime object
            date_obj = datetime.strptime(date_str, '%Y-%m-%d %H:%M:%S')
            #logger.info(f"String: {date_str} -> Date: {date_obj}")
            if date_obj > init_date:
                output_lines.append({'timestamp': date_obj, 
                                    'audit':True,
                                    'output_line': each_line.rstrip()})  #remove \n return

        if len(output_lines) ==0:
            logger.info(f"There's no data after filtering using init date {file_name} {init_date}")
        else:
            logger.info(f"Lines from Audit2 file to be added to Audit {len(output_lines)} ")
        
            
    return output_lines

class ConfigFile(Exception):
    pass

def main():

    logger = setup_logger("./newlog_smgr2.log")
    config_filen = './newlog_smgr.json'

    try:

        if os.path.isfile(config_filen):
            with open(config_filen, 'r') as f:
                config = json.load(f)
                file_quatum_sec = config['files']['file_quantum_sec']
                file_quatum_aud = config['files']['file_quantum_aud']
                file_prefix_sm_sess = config['files']['file_new_sm_sess']
                file_prefix_sm_audit = config['files']['file_new_sm_audit']
                file_prefix_name_audit2 = config['files']['file_new_audit']
        else:
            #logger.error ("Can't continue")
            raise ConfigFile (f"Can't continue without config file {config_filen}, create Config File or --Contact Support")
        
        input_file = f"{file_quatum_sec}"
        current_date = datetime.now()
        date_format = "%d%m%Y"
        output_file = f"{file_prefix_sm_sess}{current_date.strftime(date_format)}.log"
        output_file_audit = f"{file_prefix_sm_audit}{current_date.strftime(date_format)}.log"
        file_name_audit2 = f"{file_prefix_name_audit2}{current_date.strftime(date_format)}.log"

        date_forlog = datetime.now()
        date_forlog = date_forlog - timedelta (days=1) #Look for previous log 
        date_forlog_str = date_forlog.strftime("%d%m%Y.log")
        file_prev_logt = file_prefix_sm_sess + date_forlog_str
        file_prev_logt_audit = file_prefix_sm_audit + date_forlog_str
        file_name_prev_audit2 = f"{file_prefix_name_audit2}{date_forlog_str}"

        # Read previous content if exists
        previous_content, finit_date = get_previous_content (file_prev_logt, False, logger) #Second parameter is False because this is for Sessions file
 
        # Process current logs
        parsed_entries = process_logs_from_file(input_file,finit_date)
        new_output_lines = format_output(parsed_entries,'logentry') #process login and logout events

        # Remove any duplicates that might have appeared across days
        unique_lines = []
        seen_lines = set()
        for line in new_output_lines:
            # Use everything except the timestamp for comparison
            line_key = '|'.join(line['output_line'].split('|')[1:])
            #if line_key not in seen_lines:
            unique_lines.append(line['output_line'])
            seen_lines.add(line_key)
        
        # Write to output file
        with open(output_file, 'w',encoding='utf-8') as file:
            if len(unique_lines) > 0 :
                file.write('\n'.join(unique_lines))
                file.write('\n')
            # Append previous content
            file.writelines(previous_content)

        logger.info(f"Successfully processed logs. Output written to {output_file}")

        # Read previous content if exists
        previous_content, finit_date = get_previous_content (file_prev_logt_audit, True, logger) #Second paramter is True for SM_Auditlog process
        parsed_entries = process_logs_from_file(input_file,finit_date)
        parsed2 = process2 (file_quatum_aud,finit_date)

        new_output_lines = format_output(parsed_entries,'other') #process other events like password reset or locked
        new_output2 = format_aud_output(parsed2) #process other events like password reset or locked
        logger.info(f"We have processed Security {len(new_output_lines)} , and Audit {len(new_output2)} ")
        # Validate if lists are empty and combine

        if new_output_lines and new_output2:
            logger.info ("Combining...")
            combined_list = new_output_lines + new_output2
            new_output_lines = sorted(combined_list, key=lambda x: x['timestamp'],reverse=True)  # assuming 'date' is the key
        elif new_output_lines:
            logger.info ("Only Security...")
            new_output_lines = sorted(new_output_lines, key=lambda x: x['timestamp'],reverse=True)
        elif new_output2:
            logger.info ("Only Audit...")
            new_output_lines = sorted(new_output2, key=lambda x: x['timestamp'],reverse=True)
            logger.info (f"Size {len(new_output_lines)}")
        else:
            logger.info ("Both empty...")
            new_output_lines = []


        new_output3 = get_content_audit2 (file_name_audit2,file_name_prev_audit2,logger) #Get data from audit2
        if new_output3:
            logger.info ("Combining Audit and Audit2...")
            combined_list = new_output_lines + new_output3
            new_output_lines = sorted(combined_list, key=lambda x: x['timestamp'],reverse=True)  # assuming 'date' is the key
        
        # Remove any duplicates that might have appeared across days
        unique_lines = []
        seen_lines = set()
        logger.info ("Final formatting")
        for line in new_output_lines:
            # Use everything except the timestamp for comparison
            if line['audit'] == False:
                logger.info (f"Audit-False {line['output_line']}")
                vals_line = line['output_line'].split('|')
                unique_lines.append(f"{vals_line[0]} {vals_line[2]} {vals_line[4]}" )
            else:
                logger.info (f"Audit-True {line['output_line']}")
                unique_lines.append(f"{line['output_line']}")

        logger.info ("Writing output")
        # Write to output file
        with open(output_file_audit, 'w',encoding='utf-8') as file:
            if len(unique_lines) > 0 :
                file.write('\n'.join(unique_lines))
                file.write('\n')
            # Append previous content
            file.writelines(previous_content)

        logger.info(f"Successfully processed logs. Output written to {output_file_audit}")
        
    except ConfigFile as e:
        logger.error (e)

    except FileNotFoundError:
        logger.error(f"Error: Input file '{input_file}' not found.")
    except Exception as e:
        logger.error(f"An error occurred: {str(e)}")
               
    finally:
        logger.info (f"Iteraction ended")
        handlers = logger.handlers[:] 
        for handler in handlers:
            logger.removeHandler(handler)
            handler.close() 

if __name__ == "__main__":
    main()