import pandas as pd
import logging
from logging.handlers import RotatingFileHandler
import difflib
import os
import json
import shutil
from datetime import timedelta
import datetime
import csv
import pickle 

class ConfigFile(Exception):
    pass
class MissingFile(Exception):
    pass
class NoChanges(Exception):
    pass
class InfoOut(Exception):
    pass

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

def read_file_to_df (col_names,file_name):
    with open(file_name,'r') as f_in:
        reader = csv.reader(f_in)
        rows = []
        for row in reader:
            row_dict = dict(zip(col_names, row)) 
            rows.append(row_dict)         
    
    return pd.DataFrame(rows)    

def build_date_column (df_data,column_name,str_start,str_end,str_year,len_zone):
    # It is necessary to create a new column with a date varaible type, the line has many assumptions
    # both files Audit and Security from SMGR have the same structure in the log file, so we create this little function 
     
    df_data = df_data[df_data[column_name].str.contains(str_start)] # remove rows with not a valid expected format
    df_data = df_data.assign(pos0=df_data[column_name].str.find(str_end) + 1) #we use server name as separator
    df_data = df_data.assign(pos1=df_data[column_name].str.find(str_start) - 1) 
    df_data = df_data.assign(pos2=df_data[column_name].str.rfind(str_year) + len_zone) #to find year we consider timezone string

    df_data['sdate'] = df_data.apply(lambda x: x[column_name][x['pos0']:x['pos1']],axis=1)
    df_data['syear'] = df_data.apply(lambda x: x[column_name][x['pos2']:x['pos2'] + 4],axis=1) # 4 digits for year

    df_data['date'] = pd.to_datetime(df_data['sdate'] + " " + df_data['syear'], format='%b %d %H:%M:%S %Y')

    return df_data

def line_to_date (sline,str_start,str_end,str_year,len_zone):
    # It is necessary to create a new column with a date varaible type, the line has many assumptions
    # both files Audit and Security from SMGR have the same structure in the log file, so we create this little function 

    if str_start in sline: #We validate if line has a valid date, it could be and empty file with only "No Changes"
        pos0 = sline.find(str_end) + 1
        pos1 = sline.find(str_start) - 1
        pos2 = sline.rfind(str_year) + len_zone
        sdate = sline[pos0:pos1]
        syear = sline[pos2:pos2 + 4]
        fdate = pd.to_datetime(sdate + " " + syear, format='%b %d %H:%M:%S %Y')
    else: #the line could be something like this 2025-07-09 16:13:46 Action: User - testvso Disable Result: SUCCESS. , so we get first 20 chars
        try:
            fdate = pd.to_datetime(sline[:19] , format='%Y-%m-%d %H:%M:%S')
        except:
            fdate = datetime.datetime.now() - timedelta (hours=24) 
    
    return fdate


def accumulate_roles(user_roles,user,role,action):
    if user not in user_roles:
        user_roles[user] = set()

    role_minus = '(-)' + role  #try looking for a negative role which means I have a pending role to be created.
    if action == 'Create':  # Add role
        if role_minus in user_roles[user]:
            user_roles[user].discard(role_minus)  #Delete negative and 
            user_roles[user].add(role)   # Create positive
        else:
            user_roles[user].add(role)

    elif action == 'Delete':  # Remove role
        if role not in user_roles[user]:
            user_roles[user].add(role_minus)
        else:
            user_roles[user].discard(role)
    return user_roles

# Define a custom function to get the last row's index within each group
def get_last_index(group):
    return group.index[-1]

try:
    logger = setup_logger("./newlog_smgr.log")
    config_filen = './newlog_smgr.json'

    if os.path.isfile(config_filen):
        with open(config_filen, 'r') as f:
            config = json.load(f)
            file_quatum_aud = config['files']['file_quantum_aud']
            file_quatum_sec = config['files']['file_quantum_sec']
            file_prefix_audit = config['files']['file_new_audit']
            #file_prefix_secu = config['files']['file_new_secu']
            file_prev_audit = config['files']['file_prev_audit']
            file_prev_secu = config['files']['file_prev_secu']
            interval_seconds = config['other']['window_time_secs']
    else:
        #logger.error ("Can't continue")
        raise ConfigFile (f"Can't continue without config file {config_filen}, create Config File or --Contact Support")

    if not os.path.isfile(file_quatum_aud) or not os.path.isfile(file_quatum_sec):
        raise MissingFile (f"Can't find any of these files, {file_quatum_aud} {file_quatum_sec} can't continue")
    
    if not isinstance(interval_seconds, int):
        raise InfoOut (f"Wrong interval seconds {interval_seconds}, must be integer, review config file")

    column_names = ['0','1','2','3','4'] #Expected 5 columns max, some rows has only 4 columns        
    df_security = read_file_to_df (column_names,file_quatum_sec)     

    column_names = ['0','1','2','3','4','5','6'] #Expected 6 columns max, some rows has only 5 columns      
    df_audit = read_file_to_df (column_names,file_quatum_aud) 

    logger.info (f"Total rows after reading files security:  {len(df_security)} audit: {len(df_audit)}")
    word_server = "att31dc53smgrpri"
    date_forlog = datetime.datetime.now()
    date_forlog_str = date_forlog.strftime("%d%m%Y.log")
    file_new_audit = file_prefix_audit + date_forlog_str
    #file_new_secu = file_prefix_secu + date_forlog_str

    date_forlog = date_forlog - timedelta (days=1) #Look for previous log 
    date_forlog_str = date_forlog.strftime("%d%m%Y.log")
    file_prev_log = file_prefix_audit + date_forlog_str
    finit_date = None
    lines = None

    if os.path.isfile(file_prev_log): #find latest event from preiovus file
        logger.info (f"Reading previous admin log")
        last_line = ""

        with open(file_prev_log, 'r') as f:  #Read the last line from previous file
            lines = f.readlines()
            last_line = lines[-1] #get the latest event in previous iteraction and add 1 second
        
        if last_line != "" : #at least theres one line in previous file
            # this routine will transform line in date; you need to take a look to a line from log to understand delimiters used
            finit_date = line_to_date (last_line,word_server,'>',']:',10)  
            finit_date = finit_date + timedelta (seconds=1) 

    #**** Quantum Security analysis

    df_security= build_date_column (df_security,'0',word_server,'>',']:',10)
    word_for_security = 'SECURITY'
    df_sec_filter = df_security[df_security['0'].astype(str).str.contains(word_for_security)]
    if len(df_sec_filter) > 0 : 
        logger.info(f"Analysis for security starts, rows found: {len(df_sec_filter)}")
        df_sec_filter = df_sec_filter.assign(pos3=df_sec_filter['0'].str.find('User ') + 6) #position for user ID
        df_sec_filter = df_sec_filter.assign(pos4=df_sec_filter.apply(lambda row: row['0'].find(' ', row['pos3']), axis=1)) #position for user ID
        df_sec_filter = df_sec_filter.assign(pos5=df_sec_filter['0'].str.find('ipAddress:') + 10) #position for ipaddress
        df_sec_filter = df_sec_filter.assign(pos6=df_sec_filter['0'].str.find(' INFO :')) #position for ipaddress

        df_sec_filter['user'] = df_sec_filter.apply(lambda x: x['0'][x['pos3']:x['pos4']],axis=1)
        df_sec_filter['ipaddress'] = df_sec_filter.apply(lambda x: x['0'][x['pos5']:x['pos6']],axis=1)
    else:
        logger.info(f"No rows found for analysis in security file: {len(df_sec_filter)}")

    #**** Quantum Audit analysis

    if len(df_audit) > 0 :
        df_audit = df_audit.assign(sysadmin=df_audit['0'].str.find('LoginId: sysadmin_ams')) #buscar palabra sysadmin_ams , si existe descartarlo
        mask = df_audit['sysadmin'] == -1
        df_audit = df_audit [mask] #Remove rows with sysadmin

        df_audit = build_date_column (df_audit,'0',word_server,'>',']:',10)
        word_for_audit = 'RoleUserAssociation'
    else:
        logger.info ("File is empty , dataframe is empty")
    
    # Check if the column '4' exists in the DataFrame , added validation for 4th column sept-8-25
    if '4' in df_audit.columns:
        # If the column exists, apply the str.contains() filter
        df_audit_filter = df_audit[df_audit['4'].astype(str).str.contains(word_for_audit)]
        logger.info("Column '4' found, filter applied successfully.")
    else:
        # If the column does not exist, handle this case gracefully
        # For example, create an empty DataFrame or print a message
        df_audit_filter = pd.DataFrame() # Create an empty DataFrame
        logger.info("Warning: Column '4' not found in the DataFrame. No filter was applied.")


    if len (df_audit_filter) > 0 :
        logger.info(f"Analysis for audit starts, rows found: {len(df_audit_filter)}")
        df_audit_filter = df_audit_filter.assign(pos3=df_audit_filter['0'].str.find('LoginId:') + 9) #position for loginid

        df_audit_filter['loginid'] = df_audit_filter.apply(lambda x: x['0'][x['pos3']:],axis=1) 
        df_audit_filter['clienthost'] = df_audit_filter.apply(lambda x: x['1'][13:],axis=1) #clienthost
        df_audit_filter['user'] = df_audit_filter.apply(lambda x: x['6'][7:],axis=1) #user
        df_audit_filter['action'] = df_audit_filter.apply(lambda x: x['2'][9:],axis=1) #user  checar el espacio al inicio
        df_audit_filter['objectname'] = df_audit_filter.apply(lambda x: x['5'][13:],axis=1) #Object name , which for this purpose is rolename
        df_audit_filter = df_audit_filter.assign(pos4=df_audit_filter['objectname'].str.find('(')) #position for comma on object name to fin role only
        df_audit_filter = df_audit_filter.assign(rolename=df_audit_filter.apply(lambda row: row['objectname'][:row['pos4']], axis=1)) #position for user ID
        df_audit_filter['status_num'] = df_audit_filter['action'].apply(lambda x: 1 if x == 'Create' else -1)
        if finit_date != None:
            df_audit_filter = df_audit_filter[df_audit_filter['date'] >= finit_date]  #filter applying date
        logger.info(f"Rows found after date filter: {len(df_audit_filter)}")

    if len (df_audit_filter) > 0 : # we validate again since we applied a filter on line above applying date
        start_time = df_audit_filter.iloc[0]['date']  #iloc starts at 0, loc uses index from dataframe
    else:
        logger.info ("Create file with same lines as previous file, since no events found in quantumAudit.log")
        with open(file_new_audit,'w') as f_out: #we create a file even with same rows as previous file.
            if lines != None:
                for getline in lines:
                    f_out.write (getline)
            pass
        
        raise InfoOut(f"No rows found for analysis in audit file: {len(df_audit_filter)}, so just cpying previous file")

    user_roles = {}
    interval = 0
    if os.path.isfile (file_prev_audit):
        with open(file_prev_audit, 'rb') as f:
            user_roles = pickle.load(f)

    logger.info (f"Assigning interval process starts")

    if 'role_list' not in df_audit_filter.columns:
        df_audit_filter['role_list'] = pd.Series([], dtype='object') # 'object' dtype for lists

    for index, row in df_audit_filter.iterrows():
        user_roles = accumulate_roles (user_roles,row['user'],row['rolename'],row['action'])
        df_audit_filter.at[index, 'role_list'] = list(user_roles[row['user']])
        if (row['date'] - start_time).total_seconds() > interval_seconds:
            interval = interval + 1
        start_time = row['date']
        df_audit_filter.at[index, 'interval'] = interval

    with open(file_prev_audit, 'wb') as f:  #Save dict and keep for users, note: user_roles will have info for all users not only for this iteraction 
        pickle.dump(user_roles, f)

    logger.info (f"Number of intervals found {interval}")
    # Group by 'interval' and apply the custom function using transform
    df_final_interval = df_audit_filter.groupby('interval')[['interval']].apply(get_last_index)
    # Create a new DataFrame with the selected rows
    df_final_interval = df_audit_filter.loc[df_final_interval].sort_index()
    # Group by 'user' and apply the custom function using transform
    df_final_by_user = df_audit_filter.groupby('user')[['user']].apply(get_last_index)
    # Create a new DataFrame with the selected rows
    df_final_by_user = df_audit_filter.loc[df_final_by_user].sort_index()

    logger.info (f"Number of NA values for df_audit {len (df_audit[df_audit.isna().any(axis=1)])}") #Number of rows with NA values, we will transform in next step
    df_audit = df_audit.fillna('None')

    logger.info (f"Number of rows for writing file {len(df_audit)}")

    with open(file_new_audit,'w') as f_out:
        for index, row in df_audit.iterrows():
            #f_out.write (row['0'])        
            f_out.write (str(row['date'])) 

            #val_str = f"{'' if row['1'] == 'None' else row['1']}" 
            #f_out.write (val_str)   

            val_str = f"{'' if row['2'] == 'None' else row['2']}" 
            f_out.write (val_str)   
            val_str = f"{'' if row['3'] == 'None' else row['3']}"
            f_out.write (val_str) 
            #val_str = f"{'' if row['4'] == 'None' else row['4']}" 
            #f_out.write (val_str)   
            #val_str = f"{'' if row['5'] == 'None' else row['5']}" 
            #f_out.write (val_str)   
            #val_str = f"{'' if row['6'] == 'None' else row['6']}"
            #f_out.write (val_str)   
            f_out.write ('\n') 
            if index in df_final_interval.index:
                #val_str = f"{df_final_interval.loc[index]['0']} RoleUser list updated for:" 
                
                val_str = f"{df_final_interval.loc[index]['date']} RoleUser list updated for:" 
                f_out.write(val_str)
                val_str = f" {df_final_interval.loc[index]['user']}" 
                f_out.write(val_str)
                val_str = f" by: {df_final_interval.loc[index]['loginid']}" 
                f_out.write(val_str)
                val_str = f" roles: {df_final_interval.loc[index]['role_list']}" 
                f_out.write(val_str)
                f_out.write ('\n') 
            
except ConfigFile as e:
    logger.error (e)

except MissingFile as e:
    logger.info (e)

except InfoOut as e:
    logger.info (f"Ending gracefully {e}")

except NoChanges as e:
    logger.info ("Ending gracefully, no changes to report")

except Exception as e:
    logger.error(f"{e} --Contact Support",exc_info=True)
    
finally:
    logger.info (f"Iteraction ended")
    handlers = logger.handlers[:] 
    for handler in handlers:
        logger.removeHandler(handler)
        handler.close() 

